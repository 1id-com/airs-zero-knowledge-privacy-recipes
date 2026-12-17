// Poseidon hash over the BN254 scalar field, the hash H of every recipe (draft Appendix B).
// Independent implementation of the reference (non-optimised) permutation of the Poseidon paper with the circomlib / circomlibjs
// parameters (spec/poseidon_bn254_parameters.json). Only the round constants and MDS matrices are data taken from circomlibjs; the
// algorithm below is ours, mirrors the Python implementation, and is checked against circomlibjs (gate C1.2). Inputs must be
// canonical field elements (BigInt, 0 <= x < p), never reduced silently.
import { BN254_SCALAR_FIELD_PRIME } from "./bn254_field_and_baby_jubjub_constants.mjs";
import { load_specification_json_file } from "./specification_files_locator.mjs";

const parameters_specification = load_specification_json_file("poseidon_bn254_parameters.json");
const NUMBER_OF_FULL_ROUNDS = Number(parameters_specification.number_of_full_rounds);
const NUMBER_OF_PARTIAL_ROUNDS_BY_STATE_WIDTH_MINUS_TWO = parameters_specification.number_of_partial_rounds_by_input_count_minus_one.map(Number);
export const MINIMUM_INPUT_COUNT = Number(parameters_specification.minimum_input_count);
export const MAXIMUM_INPUT_COUNT = Number(parameters_specification.maximum_input_count);

let cached_round_constants_by_state_width_minus_two = null;
let cached_mds_matrices_by_state_width_minus_two = null;

function load_constants_once() {
  if (cached_round_constants_by_state_width_minus_two !== null) { return; }
  const data = load_specification_json_file(parameters_specification.round_constants_and_mds_matrices_file);
  cached_round_constants_by_state_width_minus_two = data.C.map((row) => row.map((value) => BigInt(value)));
  cached_mds_matrices_by_state_width_minus_two = data.M.map((matrix) => matrix.map((matrix_row) => matrix_row.map((value) => BigInt(value))));
}

export function raise_unless_canonical_field_element(value, description_of_the_value) {
  if (typeof value !== "bigint") { throw new TypeError(`${description_of_the_value} must be a bigint, got ${typeof value}`); }
  if (value < 0n || value >= BN254_SCALAR_FIELD_PRIME) {
    throw new RangeError(`${description_of_the_value} is not a canonical BN254 scalar field element (0 <= x < p)`);
  }
}

function raise_to_the_fifth_power(value) {
  const prime = BN254_SCALAR_FIELD_PRIME;
  const square = (value * value) % prime;
  return (((square * square) % prime) * value) % prime;
}

export function poseidon_hash_of_field_elements(input_field_elements) {
  const input_count = input_field_elements.length;
  if (!(MINIMUM_INPUT_COUNT <= input_count && input_count <= MAXIMUM_INPUT_COUNT)) {
    throw new RangeError(`Poseidon takes ${MINIMUM_INPUT_COUNT}..${MAXIMUM_INPUT_COUNT} inputs, got ${input_count}`);
  }
  input_field_elements.forEach((value, position) => { raise_unless_canonical_field_element(value, `Poseidon input ${position}`); });
  load_constants_once();
  const prime = BN254_SCALAR_FIELD_PRIME;
  const state_width = input_count + 1;
  const round_constants = cached_round_constants_by_state_width_minus_two[state_width - 2];
  const mds_matrix = cached_mds_matrices_by_state_width_minus_two[state_width - 2];
  const number_of_partial_rounds = NUMBER_OF_PARTIAL_ROUNDS_BY_STATE_WIDTH_MINUS_TWO[state_width - 2];
  const first_partial_round = NUMBER_OF_FULL_ROUNDS / 2;
  const first_round_after_partial_rounds = first_partial_round + number_of_partial_rounds;
  let state = [0n, ...input_field_elements];
  for (let round_index = 0; round_index < NUMBER_OF_FULL_ROUNDS + number_of_partial_rounds; round_index++) {
    const offset = round_index * state_width;
    for (let position = 0; position < state_width; position++) { state[position] = (state[position] + round_constants[offset + position]) % prime; }
    if (round_index < first_partial_round || round_index >= first_round_after_partial_rounds) {
      for (let position = 0; position < state_width; position++) { state[position] = raise_to_the_fifth_power(state[position]); }
    } else {
      state[0] = raise_to_the_fifth_power(state[0]);
    }
    const mixed_state = new Array(state_width);
    for (let row = 0; row < state_width; row++) {
      let accumulator = 0n;
      const mds_row = mds_matrix[row];
      for (let column = 0; column < state_width; column++) { accumulator += mds_row[column] * state[column]; }
      mixed_state[row] = accumulator % prime;
    }
    state = mixed_state;
  }
  return state[0];
}
