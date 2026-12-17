// R11 Secret Ballot (draft Section 5.11). Mirror of the Python module of the same name: read its description there (how a ballot, the casting, the tally and the audit work, what this composition
// does NOT do, and the order of the checks). Differences of form only: functions with several named inputs take one options object, octet strings are Buffers, scalars are BigInt values, authority
// indexes are integer Numbers on the wire (BigInt inside the Shamir code), ballots, results and election parameters are plain JSON values (hexadecimal text for points and scalars), and the steps that make
// or verify a zero-knowledge presentation are async. Known difference: a JSON number such as 2.0 is the integer 2 here but a float in Python, so Python refuses a threshold written 2.0 and this module accepts it.
import { createHash } from "node:crypto";
import { add_two_baby_jubjub_points } from "../../../javascript/src/core/baby_jubjub_embedded_curve_arithmetic.mjs";
import * as elgamal from "../../../javascript/src/core/exponential_elgamal_with_zero_knowledge_proofs_on_baby_jubjub.mjs";
import { derive_a_challenge_wire_text_that_covers_the_message_of_a_composition } from "../../../javascript/src/core/challenges_that_cover_the_message_of_a_composition.mjs";
import {
  DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE, decode_challenge_from_wire_text, generate_fresh_challenge_wire_text } from "../../../javascript/src/core/protocol_conventions_and_encodings.mjs";
import { SingleUseChallengeRegistryHeldInProcessMemory } from "../../../javascript/src/core/single_use_challenge_registry.mjs";
import {
  compute_lagrange_coefficients_at_zero_modulo_the_order, split_the_secret_into_shamir_shares_for_a_threshold_of_parties } from "../../../javascript/src/disclosure/shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings.mjs";
import {
  ParticipationRegistryHeldInProcessMemory, create_one_participation_presentation, verify_one_participation_presentation } from "../../r3-one-participation-per-hardware-unit/javascript/one_participation_per_hardware_unit.mjs";

export const COMPOSITION_NAME_FOR_SECRET_BALLOTS = "secret-ballot";
export const CAMPAIGN_PREFIX_OF_A_BALLOT = "ballot-";
export const BALLOT_PROOF_CONTEXT_LABEL_TEXT = "airs-zkpr-v1/ballot-proof-context";
export const BALLOT_DIGEST_LABEL_TEXT = "airs-zkpr-v1/ballot";
export const ENCRYPTED_TALLY_DIGEST_LABEL_TEXT = "airs-zkpr-v1/ballot-encrypted-tally";
export const DECRYPTION_PROOF_CONTEXT_LABEL_TEXT = "airs-zkpr-v1/ballot-decryption-proof-context";
export const MINIMUM_NUMBER_OF_CHOICES = 2;
export const MAXIMUM_NUMBER_OF_CHOICES = 32;
export const MAXIMUM_NUMBER_OF_AUTHORITIES = 32;
export const MAXIMUM_CHARACTERS_OF_A_CHOICE_NAME = 80;
export const ELECTION_IDENTIFIER_PATTERN = /^[a-z0-9][a-z0-9-]{0,39}$/;
const LOWERCASE_HEXADECIMAL_POINT_PATTERN = /^[0-9a-f]{128}$/;
const LOWERCASE_HEXADECIMAL_SCALAR_PATTERN = /^[0-9a-f]{64}$/;
const CANONICAL_AUTHORITY_INDEX_PATTERN = /^[1-9][0-9]{0,2}$/;
const CONTROL_CHARACTER_PATTERN = /\p{Cc}/u;

export class SecretBallotRefused extends Error {
  // An input is malformed or an operation was refused. `reason_code` is a short stable word (the same words as in Python); messages never contain a key, a share or a randomness.
  constructor(reason_code, safe_message) {
    super(`${reason_code}: ${safe_message}`);
    this.name = "SecretBallotRefused";
    this.reason_code = reason_code;
    this.safe_message = safe_message;
  }
}

function refuse(reason_code, safe_message) {
  return new SecretBallotRefused(reason_code, safe_message);
}

// ------------------------------------------------------------------------------------------------------------------------------------------ wire forms

function convert_a_point_to_wire_text(point) { return elgamal.encode_a_point_as_64_octets(point).toString("hex"); }

function convert_a_scalar_to_wire_text(scalar) { return elgamal.encode_a_scalar_as_32_octets(scalar).toString("hex"); }

function decode_a_point_from_wire_text_or_refuse(wire_text, reason_code, may_be_the_neutral_element = false) {
  if (typeof wire_text !== "string" || !LOWERCASE_HEXADECIMAL_POINT_PATTERN.test(wire_text)) { throw refuse(reason_code, "a point is 128 lowercase hexadecimal digits"); }
  try {
    return elgamal.decode_64_octets_as_a_group_point_or_refuse(Buffer.from(wire_text, "hex"), may_be_the_neutral_element);
  } catch (problem) {
    if (problem instanceof elgamal.ElGamalRefused) { throw refuse(reason_code, "a point is not a point of the prime-order group"); }
    throw problem;
  }
}

function decode_a_scalar_from_wire_text_or_refuse(wire_text, reason_code) {
  if (typeof wire_text !== "string" || !LOWERCASE_HEXADECIMAL_SCALAR_PATTERN.test(wire_text)) { throw refuse(reason_code, "a scalar is 64 lowercase hexadecimal digits"); }
  try {
    return elgamal.decode_32_octets_as_a_canonical_scalar_or_refuse(Buffer.from(wire_text, "hex"));
  } catch (problem) {
    if (problem instanceof elgamal.ElGamalRefused) { throw refuse(reason_code, "a scalar is not below the group order"); }
    throw problem;
  }
}

function is_a_plain_object(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function require_an_object_with_exactly_these_keys(value, expected_keys, reason_code, description) {
  if (!is_a_plain_object(value)) { throw refuse(reason_code, `${description} is an object with exactly the fields ${JSON.stringify([...expected_keys].sort())}`); }
  const actual_keys = Object.keys(value).sort();
  const sorted_expected_keys = [...expected_keys].sort();
  if (actual_keys.length !== sorted_expected_keys.length || actual_keys.some((key, position) => key !== sorted_expected_keys[position])) {
    throw refuse(reason_code, `${description} is an object with exactly the fields ${JSON.stringify(sorted_expected_keys)}`);
  }
  return value;
}

function write_an_unsigned_integer_as_octets(value, number_of_octets) {
  const octets = Buffer.alloc(number_of_octets);
  octets.writeUIntBE(value, 0, number_of_octets);
  return octets;
}

function sha256_of(...pieces) {
  return createHash("sha256").update(Buffer.concat(pieces)).digest();
}

// ------------------------------------------------------------------------------------------------------------------------------------------ the public parameters of an election

function parse_the_election_parameters_or_refuse(election_parameters) {
  const reason_code = "election_parameters_malformed";
  require_an_object_with_exactly_these_keys(election_parameters, ["election_identifier", "choice_names", "tally_public_key", "threshold", "authority_public_share_keys"], reason_code, "the election parameters");
  const election_identifier = election_parameters.election_identifier;
  if (typeof election_identifier !== "string" || !ELECTION_IDENTIFIER_PATTERN.test(election_identifier)) { throw refuse(reason_code, "an election identifier is 1 to 40 lowercase letters, digits and hyphens, not starting with a hyphen"); }
  const choice_names = election_parameters.choice_names;
  if (!Array.isArray(choice_names) || !(choice_names.length >= MINIMUM_NUMBER_OF_CHOICES && choice_names.length <= MAXIMUM_NUMBER_OF_CHOICES)) {
    throw refuse(reason_code, `an election has ${MINIMUM_NUMBER_OF_CHOICES} to ${MAXIMUM_NUMBER_OF_CHOICES} choices`);
  }
  for (const choice_name of choice_names) {
    if (typeof choice_name !== "string" || !(([...choice_name].length >= 1) && ([...choice_name].length <= MAXIMUM_CHARACTERS_OF_A_CHOICE_NAME)) || CONTROL_CHARACTER_PATTERN.test(choice_name)) {
      throw refuse(reason_code, "a choice name is 1 to 80 characters without control characters");
    }
    if (!choice_name.isWellFormed()) { throw refuse(reason_code, "a choice name is well-formed Unicode"); }
  }
  if (new Set(choice_names).size !== choice_names.length) { throw refuse(reason_code, "the choice names are all different"); }
  const tally_public_key = decode_a_point_from_wire_text_or_refuse(election_parameters.tally_public_key, reason_code);
  const authority_public_share_keys = election_parameters.authority_public_share_keys;
  if (!is_a_plain_object(authority_public_share_keys) || !(Object.keys(authority_public_share_keys).length >= 1 && Object.keys(authority_public_share_keys).length <= MAXIMUM_NUMBER_OF_AUTHORITIES)) {
    throw refuse(reason_code, `1 to ${MAXIMUM_NUMBER_OF_AUTHORITIES} authorities hold the tally key`);
  }
  const keys_by_index = new Map();
  for (const [index_text, key_text] of Object.entries(authority_public_share_keys)) {
    if (!CANONICAL_AUTHORITY_INDEX_PATTERN.test(index_text)) { throw refuse(reason_code, "an authority index is a canonical decimal number from 1"); }
    keys_by_index.set(Number(index_text), decode_a_point_from_wire_text_or_refuse(key_text, reason_code));
  }
  const sorted_indexes = [...keys_by_index.keys()].sort((first, second) => first - second);
  if (sorted_indexes.some((index, position) => index !== position + 1)) { throw refuse(reason_code, "the authority indexes are exactly 1 to n"); }
  const threshold = election_parameters.threshold;
  if (!(Number.isInteger(threshold) && threshold >= 1 && threshold <= keys_by_index.size)) { throw refuse(reason_code, "the threshold is a whole number from 1 to the number of authorities"); }
  return { election_identifier, choice_names: [...choice_names], tally_public_key, threshold, authority_public_share_keys_by_index: keys_by_index };
}

export function check_the_election_parameters(election_parameters) {
  // null when the parameters are well formed AND the tally public key is what the lowest t public share keys give back (Lagrange at zero); else a reason code. A dealer that publishes keys that do not
  // belong together is found here, before any ballot is cast. (That every other subset of t authorities gives the same key is the trust that is placed in the dealer.)
  let parsed;
  try {
    parsed = parse_the_election_parameters_or_refuse(election_parameters);
  } catch (problem) {
    if (problem instanceof SecretBallotRefused) { return problem.reason_code; }
    throw problem;
  }
  const indexes = [...parsed.authority_public_share_keys_by_index.keys()].sort((first, second) => first - second).slice(0, parsed.threshold);
  const coefficients = compute_lagrange_coefficients_at_zero_modulo_the_order(indexes.map((index) => BigInt(index)));
  let rebuilt_key = elgamal.NEUTRAL_POINT;
  indexes.forEach((index, position) => {
    rebuilt_key = add_two_baby_jubjub_points(rebuilt_key, elgamal.multiply_a_point_by_a_scalar_modulo_the_group_order(parsed.authority_public_share_keys_by_index.get(index), coefficients[position]));
  });
  return elgamal.are_two_points_equal(rebuilt_key, parsed.tally_public_key) ? null : "election_parameters_inconsistent";
}

export class TallyKeyDealing {
  // The result of the key ceremony. `election_parameters` is public. `key_shares_of_the_authorities` are SECRET, one for each authority. `secret_tally_key_scalar_that_the_dealer_saw` is the whole key: it
  // exists here because this ceremony is a DEALER's (the limit is shown by a test); a deployment that cannot trust a dealer needs distributed key generation, which this library does not have.
  constructor(election_parameters, key_shares_of_the_authorities, secret_tally_key_scalar_that_the_dealer_saw) {
    this.election_parameters = election_parameters;
    this.key_shares_of_the_authorities = key_shares_of_the_authorities;
    this.secret_tally_key_scalar_that_the_dealer_saw = secret_tally_key_scalar_that_the_dealer_saw;
  }

  toString() { return `TallyKeyDealing(election_identifier=${JSON.stringify(this.election_parameters.election_identifier)}, shares=<secret>, tally_key=<secret>)`; }

  toJSON() { return { election_parameters: this.election_parameters, key_shares_of_the_authorities: "<secret>", secret_tally_key_scalar_that_the_dealer_saw: "<secret>" }; }

  [Symbol.for("nodejs.util.inspect.custom")]() { return this.toString(); }
}

export function deal_the_tally_key_to_the_authorities({ election_identifier, choice_names, threshold, number_of_authorities }) {
  // The key ceremony of a DEALER: a random tally key x, shared among `number_of_authorities` with a threshold of `threshold` (authority indexes 1 to n). The parameters it returns are checked here.
  const secret_tally_key_scalar = elgamal.pick_a_uniformly_random_scalar_from_one_to_the_order_minus_one();
  if (!(Number.isInteger(threshold) && Number.isInteger(number_of_authorities) && threshold >= 1 && threshold <= number_of_authorities && number_of_authorities <= MAXIMUM_NUMBER_OF_AUTHORITIES)) {
    throw refuse("election_parameters_malformed", `1 <= threshold <= number of authorities <= ${MAXIMUM_NUMBER_OF_AUTHORITIES}`);
  }
  const shares = split_the_secret_into_shamir_shares_for_a_threshold_of_parties(secret_tally_key_scalar, threshold, number_of_authorities);
  const authority_public_share_keys = {};
  for (const share of shares) { authority_public_share_keys[String(share.index)] = convert_a_point_to_wire_text(elgamal.derive_the_public_key_of_a_tally_secret_key(share.share_scalar)); }
  const election_parameters = {
    election_identifier, choice_names: [...choice_names], tally_public_key: convert_a_point_to_wire_text(elgamal.derive_the_public_key_of_a_tally_secret_key(secret_tally_key_scalar)), threshold,
    authority_public_share_keys };
  const problem = check_the_election_parameters(election_parameters);
  if (problem !== null) { throw refuse(problem, "the parameters that were dealt are not usable"); }
  return new TallyKeyDealing(election_parameters, [...shares], secret_tally_key_scalar);
}

// ------------------------------------------------------------------------------------------------------------------------------------------ a ballot

function parse_a_ballot_or_refuse(parsed_parameters, ballot) {
  const reason_code = "ballot_malformed";
  require_an_object_with_exactly_these_keys(ballot, ["election_identifier", "ciphertexts", "zero_or_one_proofs", "sum_proof"], reason_code, "a ballot");
  if (ballot.election_identifier !== parsed_parameters.election_identifier) { throw refuse("ballot_for_another_election", "the ballot names another election"); }
  const number_of_choices = parsed_parameters.choice_names.length;
  if (!(Array.isArray(ballot.ciphertexts) && ballot.ciphertexts.length === number_of_choices && Array.isArray(ballot.zero_or_one_proofs) && ballot.zero_or_one_proofs.length === number_of_choices)) {
    throw refuse(reason_code, "a ballot has one ciphertext and one proof for every choice");
  }
  const ciphertexts = [];
  for (const wire_ciphertext of ballot.ciphertexts) {
    require_an_object_with_exactly_these_keys(wire_ciphertext, ["c1", "c2"], reason_code, "a ciphertext");
    ciphertexts.push({ c1: decode_a_point_from_wire_text_or_refuse(wire_ciphertext.c1, reason_code), c2: decode_a_point_from_wire_text_or_refuse(wire_ciphertext.c2, reason_code) });
  }
  const proofs = [];
  for (const wire_proof of ballot.zero_or_one_proofs) {
    require_an_object_with_exactly_these_keys(
      wire_proof, ["challenge_of_the_branch_for_zero", "challenge_of_the_branch_for_one", "response_of_the_branch_for_zero", "response_of_the_branch_for_one"], reason_code, "a zero-or-one proof");
    proofs.push({
      challenge_of_the_branch_for_zero: decode_a_scalar_from_wire_text_or_refuse(wire_proof.challenge_of_the_branch_for_zero, reason_code),
      challenge_of_the_branch_for_one: decode_a_scalar_from_wire_text_or_refuse(wire_proof.challenge_of_the_branch_for_one, reason_code),
      response_of_the_branch_for_zero: decode_a_scalar_from_wire_text_or_refuse(wire_proof.response_of_the_branch_for_zero, reason_code),
      response_of_the_branch_for_one: decode_a_scalar_from_wire_text_or_refuse(wire_proof.response_of_the_branch_for_one, reason_code) });
  }
  const wire_sum_proof = require_an_object_with_exactly_these_keys(ballot.sum_proof, ["challenge", "response"], reason_code, "the sum proof");
  const sum_proof = { challenge: decode_a_scalar_from_wire_text_or_refuse(wire_sum_proof.challenge, reason_code), response: decode_a_scalar_from_wire_text_or_refuse(wire_sum_proof.response, reason_code) };
  return { ciphertexts, zero_or_one_proofs: proofs, sum_proof };
}

function compute_the_octets_of_a_parsed_ballot(election_identifier, parsed_ballot) {
  const pieces = [Buffer.from([election_identifier.length]), Buffer.from(election_identifier, "ascii"), Buffer.from([parsed_ballot.ciphertexts.length])];
  parsed_ballot.ciphertexts.forEach((ciphertext, position) => {
    const proof = parsed_ballot.zero_or_one_proofs[position];
    pieces.push(elgamal.encode_a_point_as_64_octets(ciphertext.c1), elgamal.encode_a_point_as_64_octets(ciphertext.c2));
    for (const scalar of [proof.challenge_of_the_branch_for_zero, proof.challenge_of_the_branch_for_one, proof.response_of_the_branch_for_zero, proof.response_of_the_branch_for_one]) { pieces.push(elgamal.encode_a_scalar_as_32_octets(scalar)); }
  });
  pieces.push(elgamal.encode_a_scalar_as_32_octets(parsed_ballot.sum_proof.challenge), elgamal.encode_a_scalar_as_32_octets(parsed_ballot.sum_proof.response));
  return Buffer.concat(pieces);
}

export function compute_the_digest_octets_of_a_ballot(election_parameters, ballot) {
  // SHA-256 of label || 0x00 || the canonical octets of the ballot: election identifier (length and ASCII), the number of choices, then for every choice c1, c2 (64 octets each) and the four scalars of its
  // proof (32 each), then the two scalars of the sum proof. A ballot that is not well formed has no digest (SecretBallotRefused).
  const parsed_parameters = parse_the_election_parameters_or_refuse(election_parameters);
  const parsed_ballot = parse_a_ballot_or_refuse(parsed_parameters, ballot);
  return sha256_of(Buffer.from(BALLOT_DIGEST_LABEL_TEXT, "ascii"), Buffer.from([0]), compute_the_octets_of_a_parsed_ballot(parsed_parameters.election_identifier, parsed_ballot));
}

export function make_the_challenge_that_covers_a_ballot(election_parameters, fresh_challenge_wire_text_of_the_ballot_box, ballot) {
  // The challenge of the R3 presentation of a voter: it covers the whole ballot (through its digest), so the presentation cannot be moved to another ballot.
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_SECRET_BALLOTS, fresh_challenge_wire_text_of_the_ballot_box, Buffer.concat([Buffer.from("ballot\u0000", "ascii"), compute_the_digest_octets_of_a_ballot(election_parameters, ballot)]));
}

export function make_the_campaign_identifier_of_an_election(election_identifier) {
  return CAMPAIGN_PREFIX_OF_A_BALLOT + election_identifier;
}

function compute_the_proof_context_octets_of_a_ballot(election_identifier, fresh_challenge_wire_text) {
  // Binds every proof of a ballot to the election and to the casting: SHA-256 of label || 0x00 || identifier length (1) || identifier || the fresh challenge (32 octets, big-endian).
  let fresh_challenge_octets;
  try {
    fresh_challenge_octets = Buffer.from(decode_challenge_from_wire_text(fresh_challenge_wire_text).toString(16).padStart(64, "0"), "hex");
  } catch (problem) {
    throw refuse("fresh_challenge_malformed", "a challenge is 0x followed by 64 lowercase hexadecimal digits, not zero");
  }
  return sha256_of(Buffer.from(BALLOT_PROOF_CONTEXT_LABEL_TEXT, "ascii"), Buffer.from([0]), Buffer.from([election_identifier.length]), Buffer.from(election_identifier, "ascii"), fresh_challenge_octets);
}

function sum_the_components_of_a_ballot_for_the_sum_proof(ciphertexts) {
  // (sum of the C1, sum of the C2 minus G): if the components add up to the number 1, these two are r G and r H for r = the sum of the randomness (same exponent for bases G and H).
  const total = elgamal.sum_the_ciphertexts(ciphertexts);
  return [total.c1, elgamal.subtract_one_point_from_another(total.c2, elgamal.GENERATOR_POINT_G)];
}

export function create_a_ballot({ election_parameters, choice_index, fresh_challenge_wire_text_of_the_ballot_box, randomness_scalars_of_the_ciphertexts = undefined }) {
  // Voter side. The ballot for choice number `choice_index` (from 0), with its proofs bound to this election and this fresh challenge. `randomness_scalars_of_the_ciphertexts` (one BigInt from 1 to l - 1
  // for every choice) is for tests and for the demonstration of a receipt; a voter normally leaves it out and the randomness is made here and forgotten.
  const parsed_parameters = parse_the_election_parameters_or_refuse(election_parameters);
  const number_of_choices = parsed_parameters.choice_names.length;
  if (!(Number.isInteger(choice_index) && choice_index >= 0 && choice_index < number_of_choices)) { throw refuse("choice_unknown", "the choice is a whole number from 0 to the number of choices minus 1"); }
  const context_octets = compute_the_proof_context_octets_of_a_ballot(parsed_parameters.election_identifier, fresh_challenge_wire_text_of_the_ballot_box);
  let randomness_scalars;
  if (randomness_scalars_of_the_ciphertexts === undefined || randomness_scalars_of_the_ciphertexts === null) {
    randomness_scalars = Array.from({ length: number_of_choices }, () => elgamal.pick_a_uniformly_random_scalar_from_one_to_the_order_minus_one());
  } else {
    randomness_scalars = [...randomness_scalars_of_the_ciphertexts];
    if (randomness_scalars.length !== number_of_choices || !randomness_scalars.every((value) => typeof value === "bigint" && value >= 1n && value < elgamal.GROUP_ORDER_L)) {
      throw refuse("randomness_malformed", "one randomness scalar from 1 to l - 1 for every choice");
    }
  }
  const ciphertexts = [];
  const wire_proofs = [];
  for (let component_number = 0; component_number < number_of_choices; component_number += 1) {
    const message_bit = component_number === choice_index ? 1 : 0;
    const ciphertext = elgamal.encrypt_a_small_message_with_given_randomness(parsed_parameters.tally_public_key, message_bit, randomness_scalars[component_number]);
    const proof = elgamal.prove_that_a_ciphertext_encrypts_zero_or_one({
      tally_public_key: parsed_parameters.tally_public_key, ciphertext, message_bit, randomness_scalar: randomness_scalars[component_number], context_octets });
    ciphertexts.push(ciphertext);
    wire_proofs.push({
      challenge_of_the_branch_for_zero: convert_a_scalar_to_wire_text(proof.challenge_of_the_branch_for_zero), challenge_of_the_branch_for_one: convert_a_scalar_to_wire_text(proof.challenge_of_the_branch_for_one),
      response_of_the_branch_for_zero: convert_a_scalar_to_wire_text(proof.response_of_the_branch_for_zero), response_of_the_branch_for_one: convert_a_scalar_to_wire_text(proof.response_of_the_branch_for_one) });
  }
  const [summed_c1, summed_c2_minus_g] = sum_the_components_of_a_ballot_for_the_sum_proof(ciphertexts);
  const sum_proof = elgamal.prove_equality_of_discrete_logarithms({
    first_base: elgamal.GENERATOR_POINT_G, second_base: parsed_parameters.tally_public_key, first_image: summed_c1, second_image: summed_c2_minus_g,
    witness_scalar: randomness_scalars.reduce((total, value) => (total + value) % elgamal.GROUP_ORDER_L, 0n), context_octets });
  return {
    election_identifier: parsed_parameters.election_identifier,
    ciphertexts: ciphertexts.map((ciphertext) => ({ c1: convert_a_point_to_wire_text(ciphertext.c1), c2: convert_a_point_to_wire_text(ciphertext.c2) })),
    zero_or_one_proofs: wire_proofs,
    sum_proof: { challenge: convert_a_scalar_to_wire_text(sum_proof.challenge), response: convert_a_scalar_to_wire_text(sum_proof.response) } };
}

export function check_the_proofs_of_a_ballot({ election_parameters, ballot, fresh_challenge_wire_text }) {
  // null when the ballot is well formed and every proof holds for this election and this fresh challenge; else a reason code: `ballot_for_another_election`, `ballot_malformed`, `fresh_challenge_malformed`
  // or `ballot_proof_invalid`. Needs no secret: the box and every auditor run it.
  let parsed_parameters;
  let parsed_ballot;
  let context_octets;
  try {
    parsed_parameters = parse_the_election_parameters_or_refuse(election_parameters);
    parsed_ballot = parse_a_ballot_or_refuse(parsed_parameters, ballot);
    context_octets = compute_the_proof_context_octets_of_a_ballot(parsed_parameters.election_identifier, fresh_challenge_wire_text);
  } catch (problem) {
    if (problem instanceof SecretBallotRefused) { return problem.reason_code; }
    throw problem;
  }
  for (let position = 0; position < parsed_ballot.ciphertexts.length; position += 1) {
    if (!elgamal.verify_that_a_ciphertext_encrypts_zero_or_one({
      tally_public_key: parsed_parameters.tally_public_key, ciphertext: parsed_ballot.ciphertexts[position], proof: parsed_ballot.zero_or_one_proofs[position], context_octets })) { return "ballot_proof_invalid"; }
  }
  const [summed_c1, summed_c2_minus_g] = sum_the_components_of_a_ballot_for_the_sum_proof(parsed_ballot.ciphertexts);
  if (!elgamal.verify_equality_of_discrete_logarithms({
    first_base: elgamal.GENERATOR_POINT_G, second_base: parsed_parameters.tally_public_key, first_image: summed_c1, second_image: summed_c2_minus_g, proof: parsed_ballot.sum_proof, context_octets })) { return "ballot_proof_invalid"; }
  return null;
}

export async function create_the_presentation_that_casts_a_ballot({
  secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, verifier_origin, election_parameters, ballot, fresh_challenge_wire_text_of_the_ballot_box,
  minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, now_unix_seconds = undefined, groth16_proof_generation_engine = undefined }) {
  // Voter side: a real R3 presentation for the voting-rights list, with the campaign of this election, answering the challenge that covers this ballot.
  const parsed_parameters = parse_the_election_parameters_or_refuse(election_parameters);
  return create_one_participation_presentation({
    secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin: verifier_origin,
    campaign_identifier: make_the_campaign_identifier_of_an_election(parsed_parameters.election_identifier),
    challenge: make_the_challenge_that_covers_a_ballot(election_parameters, fresh_challenge_wire_text_of_the_ballot_box, ballot), minimum_list_size, now_unix_seconds, groth16_proof_generation_engine });
}

// ------------------------------------------------------------------------------------------------------------------------------------------ the ballot box

export class BallotBox {
  // Collects the ballots of ONE election. The parameters must be consistent (`check_the_election_parameters`).
  #election_parameters;
  #election_identifier;
  #trusted_signed_list_roots;
  #minimum_list_size;
  #maximum_root_age_in_seconds;
  #participation_registry = new ParticipationRegistryHeldInProcessMemory();
  #outstanding_fresh_challenges = new Set();
  #bulletin_entries = [];
  #voting_is_closed = false;

  constructor({ election_parameters, verifier_origin, trusted_signed_list_roots, minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS }) {
    const problem = check_the_election_parameters(election_parameters);
    if (problem !== null) { throw refuse(problem, "the election parameters are not usable"); }
    this.#election_parameters = structuredClone(election_parameters);
    this.#election_identifier = election_parameters.election_identifier;
    this.verifier_origin = verifier_origin;
    this.#trusted_signed_list_roots = trusted_signed_list_roots;
    this.#minimum_list_size = minimum_list_size;
    this.#maximum_root_age_in_seconds = maximum_root_age_in_seconds;
  }

  toJSON() { return { election: this.#election_identifier, ballots_accepted: this.#bulletin_entries.length, voting_is_closed: this.#voting_is_closed }; }

  issue_a_fresh_challenge_for_one_voter() {
    // One fresh challenge for each voter and attempt (it is remembered and works once).
    const fresh_challenge = generate_fresh_challenge_wire_text();
    this.#outstanding_fresh_challenges.add(fresh_challenge);
    return fresh_challenge;
  }

  close_the_voting() { this.#voting_is_closed = true; }

  get_the_bulletin_board() {
    // The public board: for every accepted ballot, in order, { nickname, fresh_challenge_wire_text, ballot, presentation }. Copies: changing them does not change the box.
    return structuredClone(this.#bulletin_entries);
  }

  async accept_a_ballot({ ballot, presentation, fresh_challenge_wire_text, challenge_registry = undefined, now_unix_seconds = undefined, groth16_verification_engine = undefined }) {
    // Order of the checks: voting is open; the fresh challenge was issued by this box and is unused (it is spent now); the ballot is well formed and every proof holds; then the R3 presentation for the
    // voting-rights list (the challenge covers THIS ballot; the right's nickname is recorded and works once). Returns { is_accepted, reason_code, number_of_ballots_accepted }.
    if (this.#voting_is_closed) { return { is_accepted: false, reason_code: "voting_is_closed", number_of_ballots_accepted: this.#bulletin_entries.length }; }
    const challenge_was_issued = this.#outstanding_fresh_challenges.has(fresh_challenge_wire_text);
    this.#outstanding_fresh_challenges.delete(fresh_challenge_wire_text);
    if (!challenge_was_issued) { return { is_accepted: false, reason_code: "fresh_challenge_unknown", number_of_ballots_accepted: this.#bulletin_entries.length }; }
    const problem = check_the_proofs_of_a_ballot({ election_parameters: this.#election_parameters, ballot, fresh_challenge_wire_text });
    if (problem !== null) { return { is_accepted: false, reason_code: problem, number_of_ballots_accepted: this.#bulletin_entries.length }; }
    const result = await verify_one_participation_presentation({
      presentation, relying_party_origin: this.verifier_origin, campaign_identifier: make_the_campaign_identifier_of_an_election(this.#election_identifier),
      expected_challenge: make_the_challenge_that_covers_a_ballot(this.#election_parameters, fresh_challenge_wire_text, ballot), trusted_signed_list_roots: this.#trusted_signed_list_roots,
      maximum_root_age_in_seconds: this.#maximum_root_age_in_seconds, minimum_list_size: this.#minimum_list_size, challenge_registry, participation_registry: this.#participation_registry,
      now_unix_seconds, groth16_verification_engine });
    if (!result.is_valid) { return { is_accepted: false, reason_code: result.reason_for_rejection, number_of_ballots_accepted: this.#bulletin_entries.length }; }
    this.#bulletin_entries.push({ nickname: result.nickname, fresh_challenge_wire_text, ballot: structuredClone(ballot), presentation: structuredClone(presentation) });
    return { is_accepted: true, reason_code: null, number_of_ballots_accepted: this.#bulletin_entries.length };
  }
}

// ------------------------------------------------------------------------------------------------------------------------------------------ the tally

function parse_the_encrypted_tally_or_refuse(parsed_parameters, encrypted_tally) {
  const reason_code = "encrypted_tally_malformed";
  if (!Array.isArray(encrypted_tally) || encrypted_tally.length !== parsed_parameters.choice_names.length) { throw refuse(reason_code, "the encrypted tally has one ciphertext for every choice"); }
  return encrypted_tally.map((wire_component) => {
    require_an_object_with_exactly_these_keys(wire_component, ["c1", "c2"], reason_code, "a tally ciphertext");
    return { c1: decode_a_point_from_wire_text_or_refuse(wire_component.c1, reason_code, true), c2: decode_a_point_from_wire_text_or_refuse(wire_component.c2, reason_code, true) };
  });
}

function compute_the_digest_octets_of_an_encrypted_tally(components) {
  const pieces = [Buffer.from([components.length])];
  for (const component of components) { pieces.push(elgamal.encode_a_point_as_64_octets(component.c1), elgamal.encode_a_point_as_64_octets(component.c2)); }
  return sha256_of(Buffer.from(ENCRYPTED_TALLY_DIGEST_LABEL_TEXT, "ascii"), Buffer.from([0]), ...pieces);
}

export function compute_the_encrypted_tally({ election_parameters, ballots }) {
  // The component-by-component sum of the ballots (the homomorphism); every ballot must be well formed. For no ballots every component is the neutral element.
  const parsed_parameters = parse_the_election_parameters_or_refuse(election_parameters);
  let totals = parsed_parameters.choice_names.map(() => ({ c1: elgamal.NEUTRAL_POINT, c2: elgamal.NEUTRAL_POINT }));
  for (const ballot of ballots) {
    const parsed_ballot = parse_a_ballot_or_refuse(parsed_parameters, ballot);
    totals = totals.map((total, position) => elgamal.add_two_ciphertexts(total, parsed_ballot.ciphertexts[position]));
  }
  return totals.map((total) => ({ c1: convert_a_point_to_wire_text(total.c1), c2: convert_a_point_to_wire_text(total.c2) }));
}

function compute_the_decryption_proof_context_octets(election_identifier, authority_index, digest_octets_of_the_encrypted_tally) {
  return sha256_of(Buffer.from(DECRYPTION_PROOF_CONTEXT_LABEL_TEXT, "ascii"), Buffer.from([0]), Buffer.from([election_identifier.length]), Buffer.from(election_identifier, "ascii"),
                   write_an_unsigned_integer_as_octets(authority_index, 4), digest_octets_of_the_encrypted_tally);
}

export function make_the_decryption_share_of_one_authority({ election_parameters, key_share, encrypted_tally }) {
  // One authority: for every choice, the partial decryption x_i * C1 of the tally with a proof (Chaum-Pedersen) that it used the key share whose public key is published. Only valid group points are
  // multiplied by the secret share (a point outside the prime-order subgroup would leak a part of the share).
  const parsed_parameters = parse_the_election_parameters_or_refuse(election_parameters);
  const components = parse_the_encrypted_tally_or_refuse(parsed_parameters, encrypted_tally);
  const authority_index = Number(key_share.index);
  if (!parsed_parameters.authority_public_share_keys_by_index.has(authority_index)) { throw refuse("authority_unknown", "this key share belongs to no authority of the election"); }
  const public_share_key = parsed_parameters.authority_public_share_keys_by_index.get(authority_index);
  if (!elgamal.are_two_points_equal(elgamal.multiply_a_point_by_a_scalar_modulo_the_group_order(elgamal.GENERATOR_POINT_G, key_share.share_scalar), public_share_key)) {
    throw refuse("key_share_does_not_match_the_election", "the public key of this key share is not the one published for the authority");
  }
  const context_octets = compute_the_decryption_proof_context_octets(parsed_parameters.election_identifier, authority_index, compute_the_digest_octets_of_an_encrypted_tally(components));
  const partial_decryptions = components.map((component) => {
    const partial_point = elgamal.multiply_a_point_by_a_scalar_modulo_the_group_order(component.c1, key_share.share_scalar);
    const proof = elgamal.prove_equality_of_discrete_logarithms({
      first_base: elgamal.GENERATOR_POINT_G, second_base: component.c1, first_image: public_share_key, second_image: partial_point, witness_scalar: key_share.share_scalar, context_octets });
    return { point: convert_a_point_to_wire_text(partial_point), challenge: convert_a_scalar_to_wire_text(proof.challenge), response: convert_a_scalar_to_wire_text(proof.response) };
  });
  return { authority_index, partial_decryptions };
}

function parse_a_decryption_share_or_refuse(parsed_parameters, decryption_share) {
  const reason_code = "decryption_share_malformed";
  require_an_object_with_exactly_these_keys(decryption_share, ["authority_index", "partial_decryptions"], reason_code, "a decryption share");
  const authority_index = decryption_share.authority_index;
  if (!(Number.isInteger(authority_index) && parsed_parameters.authority_public_share_keys_by_index.has(authority_index))) { throw refuse("authority_unknown", "the decryption share names no authority of the election"); }
  const partial_decryptions = decryption_share.partial_decryptions;
  if (!Array.isArray(partial_decryptions) || partial_decryptions.length !== parsed_parameters.choice_names.length) { throw refuse(reason_code, "a decryption share has one partial decryption for every choice"); }
  const parsed_partials = partial_decryptions.map((wire_partial) => {
    require_an_object_with_exactly_these_keys(wire_partial, ["point", "challenge", "response"], reason_code, "a partial decryption");
    return [decode_a_point_from_wire_text_or_refuse(wire_partial.point, reason_code, true),
            { challenge: decode_a_scalar_from_wire_text_or_refuse(wire_partial.challenge, reason_code), response: decode_a_scalar_from_wire_text_or_refuse(wire_partial.response, reason_code) }];
  });
  return [authority_index, parsed_partials];
}

export function check_a_decryption_share({ election_parameters, encrypted_tally, decryption_share }) {
  // null when the share is well formed and every proof holds (it was made with the key share whose public key is published, for this tally); else `decryption_share_malformed`, `authority_unknown`,
  // `encrypted_tally_malformed` or `decryption_share_proof_invalid`.
  let parsed_parameters;
  let components;
  let authority_index;
  let parsed_partials;
  try {
    parsed_parameters = parse_the_election_parameters_or_refuse(election_parameters);
    components = parse_the_encrypted_tally_or_refuse(parsed_parameters, encrypted_tally);
    [authority_index, parsed_partials] = parse_a_decryption_share_or_refuse(parsed_parameters, decryption_share);
  } catch (problem) {
    if (problem instanceof SecretBallotRefused) { return problem.reason_code; }
    throw problem;
  }
  const context_octets = compute_the_decryption_proof_context_octets(parsed_parameters.election_identifier, authority_index, compute_the_digest_octets_of_an_encrypted_tally(components));
  const public_share_key = parsed_parameters.authority_public_share_keys_by_index.get(authority_index);
  for (let position = 0; position < components.length; position += 1) {
    const [partial_point, proof] = parsed_partials[position];
    if (!elgamal.verify_equality_of_discrete_logarithms({
      first_base: elgamal.GENERATOR_POINT_G, second_base: components[position].c1, first_image: public_share_key, second_image: partial_point, proof, context_octets })) { return "decryption_share_proof_invalid"; }
  }
  return null;
}

export function combine_the_decryption_shares_into_the_counts({ election_parameters, encrypted_tally, decryption_shares, largest_possible_count }) {
  // Checks every share (SecretBallotRefused with the reason of the first bad one), needs at least `threshold` shares of different authorities, combines the `threshold` shares with the lowest authority
  // indexes (Lagrange at zero) and finds the count of every choice from 0 to `largest_possible_count`. `count_out_of_range` means that a plaintext sum is not a count in that range: the tally is not a sum of valid ballots.
  const parsed_parameters = parse_the_election_parameters_or_refuse(election_parameters);
  const components = parse_the_encrypted_tally_or_refuse(parsed_parameters, encrypted_tally);
  const shares_by_authority_index = new Map();
  for (const decryption_share of decryption_shares) {
    const problem = check_a_decryption_share({ election_parameters, encrypted_tally, decryption_share });
    if (problem !== null) { throw refuse(problem, "a decryption share is not acceptable"); }
    const [authority_index, parsed_partials] = parse_a_decryption_share_or_refuse(parsed_parameters, decryption_share);
    if (shares_by_authority_index.has(authority_index)) { throw refuse("decryption_share_repeated", "two decryption shares of the same authority"); }
    shares_by_authority_index.set(authority_index, parsed_partials);
  }
  if (shares_by_authority_index.size < parsed_parameters.threshold) { throw refuse("too_few_decryption_shares", "fewer decryption shares than the threshold"); }
  const chosen_indexes = [...shares_by_authority_index.keys()].sort((first, second) => first - second).slice(0, parsed_parameters.threshold);
  const coefficients = compute_lagrange_coefficients_at_zero_modulo_the_order(chosen_indexes.map((index) => BigInt(index)));
  const counts = [];
  components.forEach((component, component_number) => {
    let combined_point = elgamal.NEUTRAL_POINT;
    chosen_indexes.forEach((authority_index, position) => {
      combined_point = add_two_baby_jubjub_points(combined_point, elgamal.multiply_a_point_by_a_scalar_modulo_the_group_order(shares_by_authority_index.get(authority_index)[component_number][0], coefficients[position]));
    });
    const count = elgamal.find_the_small_message_that_a_point_encodes(elgamal.subtract_one_point_from_another(component.c2, combined_point), largest_possible_count);
    if (count === null) { throw refuse("count_out_of_range", "a plaintext sum is not a whole number in the range of the ballots"); }
    counts.push(count);
  });
  return counts;
}

export function publish_the_result({ election_parameters, bulletin_entries, decryption_shares }) {
  // What the election authority publishes after the voting: the number of ballots, the encrypted tally (the sum of the board's ballots), the decryption shares and the counts they give.
  const ballots = bulletin_entries.map((entry) => entry.ballot);
  const encrypted_tally = compute_the_encrypted_tally({ election_parameters, ballots });
  const counts = combine_the_decryption_shares_into_the_counts({ election_parameters, encrypted_tally, decryption_shares, largest_possible_count: ballots.length });
  return { election_identifier: election_parameters.election_identifier, number_of_ballots: ballots.length, encrypted_tally, decryption_shares: structuredClone([...decryption_shares]), counts };
}

function are_two_encrypted_tallies_equal(first_tally, second_tally) {
  return Array.isArray(first_tally) && first_tally.length === second_tally.length && first_tally.every((component, position) => is_a_plain_object(component) && Object.keys(component).length === 2 &&
    component.c1 === second_tally[position].c1 && component.c2 === second_tally[position].c2);
}

export async function audit_the_published_result({
  election_parameters, bulletin_entries, published_result, trusted_signed_list_roots = undefined, verifier_origin = undefined, now_unix_seconds = undefined, minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE,
  maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, groth16_verification_engine = undefined }) {
  // Anyone's check of an election from public data only. Order: the parameters; the shape of the result; for every board entry (distinct nicknames and fresh challenges, ballot proofs and, when
  // `trusted_signed_list_roots` and `verifier_origin` are given, the R3 presentation again, with a registry of its own); the number of ballots; the encrypted tally against the sum of the ballots; every decryption
  // share; the counts against the combination of the shares; and that the counts add up to the number of ballots. It cannot see a ballot that the box dropped. Returns { is_correct, reason_code, counts }.
  const incorrect = (reason_code) => ({ is_correct: false, reason_code, counts: null });
  let problem = check_the_election_parameters(election_parameters);
  if (problem !== null) { return incorrect(problem); }
  const parsed_parameters = parse_the_election_parameters_or_refuse(election_parameters);
  if (!is_a_plain_object(published_result) || Object.keys(published_result).sort().join(",") !== ["counts", "decryption_shares", "election_identifier", "encrypted_tally", "number_of_ballots"].join(",")) { return incorrect("published_result_malformed"); }
  if (published_result.election_identifier !== parsed_parameters.election_identifier) { return incorrect("published_result_malformed"); }
  const seen_nicknames = new Set();
  const seen_fresh_challenges = new Set();
  const verifying_registry = new ParticipationRegistryHeldInProcessMemory();
  const verifying_challenge_registry = new SingleUseChallengeRegistryHeldInProcessMemory(); // the audit's own: the process-wide default registry has already seen these challenges when the box accepted the ballots
  const ballots = [];
  for (const entry of bulletin_entries) {
    if (!is_a_plain_object(entry) || Object.keys(entry).sort().join(",") !== ["ballot", "fresh_challenge_wire_text", "nickname", "presentation"].join(",")) { return incorrect("bulletin_entry_malformed"); }
    if (seen_nicknames.has(entry.nickname)) { return incorrect("two_ballots_with_the_same_nickname"); }
    if (seen_fresh_challenges.has(entry.fresh_challenge_wire_text)) { return incorrect("fresh_challenge_used_twice"); }
    seen_nicknames.add(entry.nickname);
    seen_fresh_challenges.add(entry.fresh_challenge_wire_text);
    problem = check_the_proofs_of_a_ballot({ election_parameters, ballot: entry.ballot, fresh_challenge_wire_text: entry.fresh_challenge_wire_text });
    if (problem !== null) { return incorrect(problem); }
    if (trusted_signed_list_roots !== undefined && trusted_signed_list_roots !== null && verifier_origin !== undefined && verifier_origin !== null) {
      const result = await verify_one_participation_presentation({
        presentation: entry.presentation, relying_party_origin: verifier_origin, campaign_identifier: make_the_campaign_identifier_of_an_election(parsed_parameters.election_identifier),
        expected_challenge: make_the_challenge_that_covers_a_ballot(election_parameters, entry.fresh_challenge_wire_text, entry.ballot), trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size,
        challenge_registry: verifying_challenge_registry, participation_registry: verifying_registry, now_unix_seconds, groth16_verification_engine });
      if (!result.is_valid) { return incorrect(result.reason_for_rejection); }
      if (result.nickname !== entry.nickname) { return incorrect("nickname_of_the_entry_is_not_the_one_proved"); }
    }
    ballots.push(entry.ballot);
  }
  if (!Number.isInteger(published_result.number_of_ballots) || published_result.number_of_ballots !== ballots.length) { return incorrect("number_of_ballots_wrong"); }
  let recomputed_tally;
  try {
    recomputed_tally = compute_the_encrypted_tally({ election_parameters, ballots });
  } catch (refusal) {
    if (refusal instanceof SecretBallotRefused) { return incorrect(refusal.reason_code); }
    throw refusal;
  }
  if (!are_two_encrypted_tallies_equal(published_result.encrypted_tally, recomputed_tally)) { return incorrect("encrypted_tally_does_not_match_the_ballots"); }
  let recomputed_counts;
  try {
    recomputed_counts = combine_the_decryption_shares_into_the_counts({
      election_parameters, encrypted_tally: recomputed_tally, decryption_shares: Array.isArray(published_result.decryption_shares) ? published_result.decryption_shares : [null], largest_possible_count: ballots.length });
  } catch (refusal) {
    if (refusal instanceof SecretBallotRefused) { return incorrect(refusal.reason_code); }
    throw refusal;
  }
  const counts = published_result.counts;
  if (!(Array.isArray(counts) && counts.every((count) => Number.isInteger(count))) || counts.length !== recomputed_counts.length || counts.some((count, position) => count !== recomputed_counts[position])) {
    return incorrect("count_does_not_match_the_decryption");
  }
  if (counts.reduce((total, count) => total + count, 0) !== ballots.length) { return incorrect("counts_do_not_add_up_to_the_ballots"); }
  return { is_correct: true, reason_code: null, counts: recomputed_counts };
}
