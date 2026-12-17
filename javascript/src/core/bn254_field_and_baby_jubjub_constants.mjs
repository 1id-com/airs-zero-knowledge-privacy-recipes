// BN254 scalar field and Baby Jubjub constants, read from spec/bn254_scalar_field_and_baby_jubjub_constants.json (all BigInt).
import { load_specification_json_file } from "./specification_files_locator.mjs";

const constants_specification = load_specification_json_file("bn254_scalar_field_and_baby_jubjub_constants.json");

export const BN254_SCALAR_FIELD_PRIME = BigInt(constants_specification.bn254_scalar_field_prime_p);
export const BABY_JUBJUB_COEFFICIENT_A = BigInt(constants_specification.baby_jubjub_a);
export const BABY_JUBJUB_COEFFICIENT_D = BigInt(constants_specification.baby_jubjub_d);
export const BABY_JUBJUB_FULL_GROUP_ORDER = BigInt(constants_specification.baby_jubjub_full_group_order);
export const BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L = BigInt(constants_specification.baby_jubjub_prime_subgroup_order_l);
export const BABY_JUBJUB_COFACTOR = BigInt(constants_specification.baby_jubjub_cofactor);
export const BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP = [
  BigInt(constants_specification.baby_jubjub_base8_generator_of_the_prime_subgroup[0]),
  BigInt(constants_specification.baby_jubjub_base8_generator_of_the_prime_subgroup[1])];
export const BABY_JUBJUB_NEUTRAL_POINT = [0n, 1n];

if (BABY_JUBJUB_FULL_GROUP_ORDER !== BABY_JUBJUB_COFACTOR * BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L) {
  throw new Error("specification error: full group order is not cofactor times the prime subgroup order");
}
