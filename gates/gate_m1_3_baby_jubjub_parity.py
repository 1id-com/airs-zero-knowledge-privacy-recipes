"""Phase -1 gate P-1.3 BABY JUBJUB PARITY test -- our Python curve arithmetic and key map P(secret) equal circomlibjs and the circuit.
RUN PRECONDITIONS: `npm install` done; project virtualenv python (.venv312/bin/python). No network.

Case: P(secret) = secret * Base8 on Baby Jubjub, the "public key derived from the secret" of draft Appendix B, plus the hazard that
motivates a range check: P(secret) = P(secret + l) while the nickname H(scope, secret) differs, so a circuit that only uses circomlib's
BabyPbk (which accepts any 253-bit input) would let one list entry produce two nicknames per scope.

Checks -- GATED vs REPORTED:
  1. constants from three independent sources agree: GATED -- spec file (read by our code), circomlibjs (oracle), and the numbers
     written inside circomlib's circuits/babyjub.circom (parsed from its text). Also Base8 lies on the curve, has order l (l*Base8 is
     the neutral point), l is prime, full order = 8*l, Base8 = 8*Generator.
  2. P(secret) parity with circomlibjs: GATED -- 500 seeded random canonical secrets plus the boundary secrets {1, 2, 3, l-2, l-1,
     2^250}: 0 mismatches. Plus unreduced scalars {l, l+1, 2^252, 2^253-1} compared with the unreduced multiplication.
  3. point addition parity with circomlibjs: GATED -- 200 seeded random pairs plus the special pairs (doubling, P + neutral,
     P + (-P), P + the order-2 point): 0 mismatches.
  4. circuit parity: GATED -- compiled circomlib BabyPbk circuit witness equals our P(secret) for 50 seeded canonical secrets: 0 mismatches.
  5. the hazard: GATED (demonstrates that a range check is required) -- for 20 secrets s, BabyPbk ACCEPTS s + l and returns the same
     point as s, Python agrees, while Poseidon(scope, s) != Poseidon(scope, s + l); and BabyPbk rejects inputs >= 2^253.
  6. refusal: GATED -- our canonical-secret function refuses 0, l, l+1, p, a negative number, a bool and a float.
  7. negative control of this gate: GATED -- with Base8 corrupted in memory the comparison with the oracle MUST fail (then restored).
  8. speed: REPORTED -- milliseconds per P(secret) in pure Python.

Artifact: evidence/phase_m1_3_baby_jubjub_parity.json
Approximate runtime: 25 s.
"""
import random
import re
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic as curve_module  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core import bn254_field_and_baby_jubjub_constants as constants  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements  # noqa: E402

RANDOM_SEED = 20261215
P = constants.BN254_SCALAR_FIELD_PRIME
L = constants.BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def is_probably_prime_by_miller_rabin(candidate, random_generator, rounds=24):
  if candidate < 4:
    return candidate in (2, 3)
  if candidate % 2 == 0:
    return False
  odd_part, doublings = candidate - 1, 0
  while odd_part % 2 == 0:
    odd_part //= 2
    doublings += 1
  for _ in range(rounds):
    base = random_generator.randrange(2, candidate - 1)
    value = pow(base, odd_part, candidate)
    if value in (1, candidate - 1):
      continue
    for _ in range(doublings - 1):
      value = value * value % candidate
      if value == candidate - 1:
        break
    else:
      return False
  return True


def decimal_pair_to_ints(pair):
  return (int(pair[0]), int(pair[1]))


def main():
  print("=== Phase -1 BABY JUBJUB PARITY test ===")
  check_count = 8
  random_generator = random.Random(RANDOM_SEED)

  print_check_banner(1, check_count, "constants from three sources; group structure of Base8")
  oracle_constants = toolchain.run_node_oracle_command({"command": "babyjub_constants"}, "oracle_babyjub_constants")
  circom_source_text = (PROJECT_ROOT / "node_modules" / "circomlib" / "circuits" / "babyjub.circom").read_text()
  base8_in_circom_source = re.search(r"BASE8\[2\]\s*=\s*\[\s*(\d+)\s*,\s*(\d+)\s*\]", circom_source_text)
  a_values_in_circom_source = set(re.findall(r"var a = (\d+);", circom_source_text))
  d_values_in_circom_source = set(re.findall(r"var d = (\d+);", circom_source_text))
  if not (base8_in_circom_source is not None and len(a_values_in_circom_source) == 1 and len(d_values_in_circom_source) == 1):
    raise AssertionError("could not parse the constants from circomlib's babyjub.circom")
  ours = {
    "A": str(constants.BABY_JUBJUB_COEFFICIENT_A), "D": str(constants.BABY_JUBJUB_COEFFICIENT_D),
    "Base8": [str(value) for value in constants.BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP],
    "order": str(constants.BABY_JUBJUB_FULL_GROUP_ORDER), "subOrder": str(L), "p": str(P)}
  for key in ("A", "D", "Base8", "order", "subOrder", "p"):
    if not (ours[key] == oracle_constants[key]):
      raise AssertionError(f"constant {key} differs between the spec file and circomlibjs: {ours[key]} vs {oracle_constants[key]}")
  if not (list(base8_in_circom_source.groups()) == ours["Base8"]
          and a_values_in_circom_source == {ours["A"]} and d_values_in_circom_source == {ours["D"]}):
    raise AssertionError("constants in the spec file differ from the numbers written in circomlib's babyjub.circom")
  base8 = constants.BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP
  generator = decimal_pair_to_ints(oracle_constants["Generator"])
  structure_facts = {
    "Base8 is on the curve": curve_module.is_point_on_baby_jubjub_curve(base8),
    "l * Base8 is the neutral point": curve_module.multiply_baby_jubjub_point_by_unreduced_scalar(base8, L) == (0, 1),
    "Base8 is not the neutral point": base8 != (0, 1),
    "l is prime": is_probably_prime_by_miller_rabin(L, random_generator),
    "full order equals 8 * l": constants.BABY_JUBJUB_FULL_GROUP_ORDER == 8 * L,
    "Base8 equals 8 * Generator": curve_module.multiply_baby_jubjub_point_by_unreduced_scalar(generator, 8) == base8,
    "p is prime": is_probably_prime_by_miller_rabin(P, random_generator)}
  for fact, holds in structure_facts.items():
    print(f"      {fact}: {holds}")
  if not (all(structure_facts.values())):
    raise AssertionError(f"curve structure facts failed: {[fact for fact, holds in structure_facts.items() if not holds]}")
  print("      PASS")

  print_check_banner(2, check_count, "P(secret) vs circomlibjs (500 random + boundaries + unreduced scalars)")
  boundary_secrets = [1, 2, 3, L - 2, L - 1, 1 << 250]
  canonical_secrets = boundary_secrets + [random_generator.randrange(1, L) for _ in range(500)]
  unreduced_scalars = [L, L + 1, 1 << 252, (1 << 253) - 1]
  oracle_points = toolchain.run_node_oracle_command(
    {"command": "babyjub_multiply_base8", "scalars": [str(value) for value in canonical_secrets + unreduced_scalars]},
    "oracle_babyjub_mul")["points"]
  mismatches = 0
  for index, secret in enumerate(canonical_secrets):
    if not (curve_module.derive_public_key_point_from_canonical_secret_scalar(secret) == decimal_pair_to_ints(oracle_points[index])):
      mismatches += 1
  for index, scalar in enumerate(unreduced_scalars):
    oracle_point = decimal_pair_to_ints(oracle_points[len(canonical_secrets) + index])
    if not (curve_module.multiply_baby_jubjub_point_by_unreduced_scalar(base8, scalar) == oracle_point):
      mismatches += 1
  print(f"      compared {len(canonical_secrets) + len(unreduced_scalars)} scalars; mismatches: {mismatches}")
  if not (mismatches == 0):
    raise AssertionError(f"{mismatches} P(secret) values differ between our implementation and circomlibjs")
  print("      PASS")

  print_check_banner(3, check_count, "point addition vs circomlibjs (200 random pairs + special pairs)")
  random_points = [curve_module.multiply_baby_jubjub_point_by_unreduced_scalar(base8, random_generator.randrange(1, L)) for _ in range(40)]
  pairs = [(random_generator.choice(random_points), random_generator.choice(random_points)) for _ in range(200)]
  a_point = random_points[0]
  order_two_point = (0, P - 1)
  pairs += [(a_point, a_point), (a_point, (0, 1)), ((0, 1), a_point), (a_point, ((P - a_point[0]) % P, a_point[1])),
            (a_point, order_two_point), (order_two_point, order_two_point), ((0, 1), (0, 1))]
  oracle_sums = toolchain.run_node_oracle_command(
    {"command": "babyjub_add_points", "pairs": [[[str(x) for x in first], [str(x) for x in second]] for first, second in pairs]},
    "oracle_babyjub_add")["points"]
  addition_mismatches = sum(
    1 for index, (first, second) in enumerate(pairs)
    if not (curve_module.add_two_baby_jubjub_points(first, second) == decimal_pair_to_ints(oracle_sums[index])))
  negation_gives_neutral = curve_module.add_two_baby_jubjub_points(a_point, ((P - a_point[0]) % P, a_point[1])) == (0, 1)
  print(f"      compared {len(pairs)} pairs; mismatches: {addition_mismatches}; P + (-P) is the neutral point: {negation_gives_neutral}")
  if not (addition_mismatches == 0 and negation_gives_neutral):
    raise AssertionError(f"{addition_mismatches} additions differ from circomlibjs (or P + (-P) is not neutral)")
  print("      PASS")

  print_check_banner(4, check_count, "BabyPbk circuit witness vs our P(secret) (50 secrets)")
  compiled = toolchain.compile_circuit_with_circom2(
    PROJECT_ROOT / "prototypes" / "p1_2_p1_3_primitives" / "baby_public_key_from_secret.circom", toolchain.BUILD_DIRECTORY / "p1_3", "babypbk")
  circuit_secrets = canonical_secrets[:50]
  witness_reply = toolchain.run_node_oracle_command(
    {"command": "circuit_witness_prefix", "wasm_path": compiled["wasm_path"], "prefix_length": 3,
     "inputs": [{"secret_scalar": str(secret)} for secret in circuit_secrets]}, "oracle_witness_babypbk")
  circuit_mismatches = 0
  for secret, result in zip(circuit_secrets, witness_reply["results"]):
    expected = curve_module.derive_public_key_point_from_canonical_secret_scalar(secret)
    if not (result["ok"] and (int(result["witness_prefix"][1]), int(result["witness_prefix"][2])) == expected):
      circuit_mismatches += 1
  print(f"      BabyPbk constraints (default O1): {compiled['constraint_count']}; compared {len(circuit_secrets)} secrets; mismatches: {circuit_mismatches}")
  if not (circuit_mismatches == 0):
    raise AssertionError(f"{circuit_mismatches} of {len(circuit_secrets)} circuit outputs differ from our P(secret)")
  print("      PASS")

  print_check_banner(5, check_count, "the hazard: BabyPbk accepts secret + l (same point), the nickname differs; range check is required")
  hazard_secrets = [random_generator.randrange(1, L) for _ in range(20)]
  hazard_reply = toolchain.run_node_oracle_command(
    {"command": "circuit_witness_prefix", "wasm_path": compiled["wasm_path"], "prefix_length": 3,
     "inputs": [{"secret_scalar": str(secret + L)} for secret in hazard_secrets] + [{"secret_scalar": str(1 << 253)}, {"secret_scalar": str(P - 1)}]},
    "oracle_witness_hazard")
  scope_for_demonstration = 1234567890123456789
  hazard_demonstrations = 0
  for secret, result in zip(hazard_secrets, hazard_reply["results"][:20]):
    same_point_in_circuit = result["ok"] and (int(result["witness_prefix"][1]), int(result["witness_prefix"][2])) == (
      curve_module.derive_public_key_point_from_canonical_secret_scalar(secret))
    nicknames_differ = poseidon_hash_of_field_elements([scope_for_demonstration, secret]) != poseidon_hash_of_field_elements(
      [scope_for_demonstration, secret + L])
    if same_point_in_circuit and nicknames_differ:
      hazard_demonstrations += 1
  too_large_rejected = [not outcome["ok"] for outcome in hazard_reply["results"][20:]]
  print(f"      secrets for which BabyPbk(s+l) == P(s) while nicknames differ: {hazard_demonstrations} of 20; "
        f"inputs 2^253 and p-1 rejected by BabyPbk: {too_large_rejected}")
  if not (hazard_demonstrations == 20 and all(too_large_rejected)):
    raise AssertionError("the hazard demonstration did not behave as designed; revisit the range-check decision")
  print("      PASS (the circuit MUST range-check secret < l itself)")

  print_check_banner(6, check_count, "our canonical-secret function refuses non-canonical secrets")
  refusals = {}
  for name, bad_secret in (("0", 0), ("l", L), ("l+1", L + 1), ("p", P), ("negative", -5), ("bool", True), ("float", 3.0)):
    try:
      curve_module.derive_public_key_point_from_canonical_secret_scalar(bad_secret)
      refusals[name] = False
    except (ValueError, TypeError):
      refusals[name] = True
  print(f"      refused: {refusals}")
  if not (all(refusals.values())):
    raise AssertionError(f"some non-canonical secrets were accepted: {refusals}")
  print("      PASS")

  print_check_banner(7, check_count, "negative control: corrupted Base8 must be detected by the comparison")
  original_base8 = curve_module.BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP
  reference_secret = canonical_secrets[10]
  oracle_reference_point = decimal_pair_to_ints(oracle_points[10])
  curve_module.BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP = (original_base8[0] + 1, original_base8[1])
  try:
    corrupted_result = curve_module.derive_public_key_point_from_canonical_secret_scalar(reference_secret)
  finally:
    curve_module.BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP = original_base8
  restored_result = curve_module.derive_public_key_point_from_canonical_secret_scalar(reference_secret)
  print(f"      corrupted result differs from oracle: {corrupted_result != oracle_reference_point}; restored equals oracle: {restored_result == oracle_reference_point}")
  if not (corrupted_result != oracle_reference_point and restored_result == oracle_reference_point):
    raise AssertionError("negative control failed: the comparison cannot tell a corrupted Base8 from the genuine one")
  print("      PASS")

  print_check_banner(8, check_count, "speed (reported, not gated)")
  started = time.perf_counter()
  for secret in canonical_secrets[:50]:
    curve_module.derive_public_key_point_from_canonical_secret_scalar(secret)
  milliseconds_per_key = (time.perf_counter() - started) / 50 * 1000
  print(f"      {milliseconds_per_key:.1f} ms per P(secret) in pure Python")

  artifact_path = toolchain.write_evidence_json("phase_m1_3_baby_jubjub_parity", {
    "constants_checked_against": ["spec file", "circomlibjs 0.1.7", "circomlib 2.0.5 babyjub.circom text"],
    "canonical_secrets_compared": len(canonical_secrets), "unreduced_scalars_compared": len(unreduced_scalars),
    "scalar_mismatches": mismatches, "addition_pairs_compared": len(pairs), "addition_mismatches": addition_mismatches,
    "circuit_secrets_compared": len(circuit_secrets), "circuit_mismatches": circuit_mismatches,
    "babypbk_constraints_at_default_O1": compiled["constraint_count"],
    "hazard_secrets_where_secret_plus_l_gives_same_point_but_different_nickname": hazard_demonstrations,
    "python_milliseconds_per_public_key": milliseconds_per_key, "random_seed": RANDOM_SEED})
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE -1 BABY JUBJUB PARITY CHECKS PASS ===")


if __name__ == "__main__":
  main()
