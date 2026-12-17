"""Poseidon hash over the BN254 scalar field, the hash H of every recipe (draft Appendix B).

Independent implementation of the reference (non-optimised) permutation of the Poseidon paper with the circomlib /
circomlibjs parameters (spec/poseidon_bn254_parameters.json). Only the round constants and MDS matrices are data
taken from circomlibjs; the algorithm below is ours and is checked against circomlibjs and against the compiled
circomlib circuit (gates P-1.2 and C1.2). Inputs must be canonical field elements: 0 <= x < p, never reduced silently.
"""
from __future__ import annotations

from typing import List, Optional, Sequence

from .bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME
from .specification_files_locator import load_specification_json_file

_parameters_specification = load_specification_json_file("poseidon_bn254_parameters.json")
NUMBER_OF_FULL_ROUNDS = int(_parameters_specification["number_of_full_rounds"])
NUMBER_OF_PARTIAL_ROUNDS_BY_STATE_WIDTH_MINUS_TWO = [
  int(value) for value in _parameters_specification["number_of_partial_rounds_by_input_count_minus_one"]]
MINIMUM_INPUT_COUNT = int(_parameters_specification["minimum_input_count"])
MAXIMUM_INPUT_COUNT = int(_parameters_specification["maximum_input_count"])

_cached_round_constants_by_state_width_minus_two: Optional[List[List[int]]] = None
_cached_mds_matrices_by_state_width_minus_two: Optional[List[List[List[int]]]] = None


def _load_constants_once() -> None:
  global _cached_round_constants_by_state_width_minus_two, _cached_mds_matrices_by_state_width_minus_two
  if _cached_round_constants_by_state_width_minus_two is not None:
    return
  data = load_specification_json_file(_parameters_specification["round_constants_and_mds_matrices_file"])
  _cached_round_constants_by_state_width_minus_two = [[int(value, 16) for value in row] for row in data["C"]]
  _cached_mds_matrices_by_state_width_minus_two = [
    [[int(value, 16) for value in matrix_row] for matrix_row in matrix] for matrix in data["M"]]


def raise_unless_canonical_field_element(value: int, description_of_the_value: str) -> None:
  if not isinstance(value, int) or isinstance(value, bool):
    raise TypeError(f"{description_of_the_value} must be an int, got {type(value).__name__}")
  if not (0 <= value < BN254_SCALAR_FIELD_PRIME):
    raise ValueError(f"{description_of_the_value} is not a canonical BN254 scalar field element (0 <= x < p)")


def poseidon_hash_of_field_elements(input_field_elements: Sequence[int]) -> int:
  """Return Poseidon(inputs) as one field element (capacity element 0, first state element of the output)."""
  input_count = len(input_field_elements)
  if not (MINIMUM_INPUT_COUNT <= input_count <= MAXIMUM_INPUT_COUNT):
    raise ValueError(f"Poseidon takes {MINIMUM_INPUT_COUNT}..{MAXIMUM_INPUT_COUNT} inputs, got {input_count}")
  for position, value in enumerate(input_field_elements):
    raise_unless_canonical_field_element(value, f"Poseidon input {position}")
  _load_constants_once()
  prime = BN254_SCALAR_FIELD_PRIME
  state_width = input_count + 1
  round_constants = _cached_round_constants_by_state_width_minus_two[state_width - 2]
  mds_matrix = _cached_mds_matrices_by_state_width_minus_two[state_width - 2]
  number_of_partial_rounds = NUMBER_OF_PARTIAL_ROUNDS_BY_STATE_WIDTH_MINUS_TWO[state_width - 2]
  first_partial_round = NUMBER_OF_FULL_ROUNDS // 2
  first_round_after_partial_rounds = first_partial_round + number_of_partial_rounds
  state = [0] + list(input_field_elements)
  for round_index in range(NUMBER_OF_FULL_ROUNDS + number_of_partial_rounds):
    offset = round_index * state_width
    state = [(state[position] + round_constants[offset + position]) % prime for position in range(state_width)]
    if round_index < first_partial_round or round_index >= first_round_after_partial_rounds:
      for position in range(state_width):
        square = state[position] * state[position] % prime
        state[position] = square * square % prime * state[position] % prime
    else:
      square = state[0] * state[0] % prime
      state[0] = square * square % prime * state[0] % prime
    state = [
      sum(mds_row[column] * state[column] for column in range(state_width)) % prime for mds_row in mds_matrix]
  return state[0]
