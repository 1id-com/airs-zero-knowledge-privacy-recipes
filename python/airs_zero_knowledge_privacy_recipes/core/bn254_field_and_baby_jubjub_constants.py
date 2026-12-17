"""BN254 scalar field and Baby Jubjub constants, read from spec/bn254_scalar_field_and_baby_jubjub_constants.json."""
from __future__ import annotations

from typing import Tuple

from .specification_files_locator import load_specification_json_file

_constants_specification = load_specification_json_file("bn254_scalar_field_and_baby_jubjub_constants.json")

BN254_SCALAR_FIELD_PRIME = int(_constants_specification["bn254_scalar_field_prime_p"])
BABY_JUBJUB_COEFFICIENT_A = int(_constants_specification["baby_jubjub_a"])
BABY_JUBJUB_COEFFICIENT_D = int(_constants_specification["baby_jubjub_d"])
BABY_JUBJUB_FULL_GROUP_ORDER = int(_constants_specification["baby_jubjub_full_group_order"])
BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L = int(_constants_specification["baby_jubjub_prime_subgroup_order_l"])
BABY_JUBJUB_COFACTOR = int(_constants_specification["baby_jubjub_cofactor"])
BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP: Tuple[int, int] = (
  int(_constants_specification["baby_jubjub_base8_generator_of_the_prime_subgroup"][0]),
  int(_constants_specification["baby_jubjub_base8_generator_of_the_prime_subgroup"][1]))
BABY_JUBJUB_NEUTRAL_POINT: Tuple[int, int] = (0, 1)

if BABY_JUBJUB_FULL_GROUP_ORDER != BABY_JUBJUB_COFACTOR * BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L:
  raise AssertionError("specification error: full group order is not cofactor times the prime subgroup order")
