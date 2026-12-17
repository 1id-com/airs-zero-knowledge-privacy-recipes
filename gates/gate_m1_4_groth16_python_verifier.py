"""Phase -1 gate P-1.4 GROTH16 VERIFIER IN PURE PYTHON -- our py_ecc verifier agrees with snarkjs on valid proofs and rejects every mutation.
RUN PRECONDITIONS: `npm install` done; project virtualenv python (.venv312/bin/python); public powers of tau 2^12 present in
build/ptau (downloaded by gate P-1.1 or by this gate through the dev toolchain; network needed only the first time).

Case: Python reference implementation must verify proofs by itself (no JavaScript at verification time) -- RC-07 verify function.
The proofs and verification key come from snarkjs (the oracle); the verifier under test is
python/airs_zero_knowledge_privacy_recipes/proving/groth16_proof_verifier_in_pure_python_using_py_ecc.py

Checks -- GATED vs REPORTED:
  1. oracle: GATED -- snarkjs itself accepts each of 5 valid proofs (different inputs, 5 public signals each).
  2. positive: GATED -- our verifier accepts all 5 valid proofs.
  3. negative: GATED -- our verifier REJECTS every one of 18 mutated cases (tampered signals, off-curve and wrong points, a G2 point on
     the twist curve but outside the prime-order subgroup, point at infinity, non-canonical aliases of valid numbers, wrong counts,
     wrong verification key, wrong protocol name). The verdict of snarkjs on the same cases is REPORTED (a case snarkjs accepts but we
     reject documents where we are deliberately stricter; a case we accept but snarkjs rejects would be a gate failure -- covered
     because we must reject all 18).
  4. the mutated G2 point really is outside the subgroup: GATED (otherwise the case would not test what it claims).
  5. speed: REPORTED -- seconds for one valid verification in our verifier and in snarkjs.

Artifact: evidence/phase_m1_4_groth16_python_verifier.json
Approximate runtime: 60 s.
"""
import copy
import json
import random
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
from py_ecc.optimized_bn128 import FQ, FQ2, G1, add, b2, curve_order, field_modulus, is_on_curve, multiply, neg, normalize  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.groth16_proof_verifier_in_pure_python_using_py_ecc import (  # noqa: E402
  PurePythonGroth16ProofVerifierUsingPyEcc)

RANDOM_SEED = 20261215
NUMBER_OF_VALID_PROOFS = 5
WORKING_DIRECTORY = toolchain.BUILD_DIRECTORY / "p1_4"


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def square_root_in_fq2_or_none(value):
  """Square root in Fq2 (q = 3 mod 4), Adj and Rodriguez-Henriquez algorithm 9; None when value is a non-residue."""
  q = field_modulus
  a1 = value ** ((q - 3) // 4)
  alpha = a1 * a1 * value
  conjugate_of_alpha = FQ2([alpha.coeffs[0], (-alpha.coeffs[1]) % q])
  a0 = conjugate_of_alpha * alpha
  minus_one = FQ2([q - 1, 0])
  if a0 == minus_one:
    return None
  x0 = a1 * value
  if alpha == minus_one:
    return FQ2([0, 1]) * x0
  return ((FQ2.one() + alpha) ** ((q - 1) // 2)) * x0


def find_point_on_the_twist_curve_outside_the_prime_order_subgroup(random_generator):
  while True:
    x = FQ2([random_generator.randrange(field_modulus), random_generator.randrange(field_modulus)])
    right_hand_side = x * x * x + b2
    y = square_root_in_fq2_or_none(right_hand_side)
    if y is not None and y * y == right_hand_side:
      point = (x, y, FQ2.one())
      if is_on_curve(point, b2) and not (multiply(point, curve_order)[2] == FQ2.zero()):
        return point


def g1_point_to_snarkjs_json(point):
  x, y = normalize(point)
  return [str(x.n), str(y.n), "1"]


def g2_point_to_snarkjs_json(point):
  x, y = normalize(point)
  return [[str(x.coeffs[0]), str(x.coeffs[1])], [str(y.coeffs[0]), str(y.coeffs[1])], ["1", "0"]]


def build_mutation_cases(verification_key, proof, public_signals, other_circuit_verification_key, random_generator):
  """Returns a list of (name, verification_key, proof, public_signals); every one is invalid and must be rejected."""
  cases = []

  def mutated(name, mutate):
    new_key, new_proof, new_signals = copy.deepcopy(verification_key), copy.deepcopy(proof), copy.deepcopy(public_signals)
    mutate(new_key, new_proof, new_signals)
    cases.append((name, new_key, new_proof, new_signals))

  mutated("public signal 0 incremented by one", lambda k, p, s: s.__setitem__(0, str(int(s[0]) + 1)))
  mutated("public signals 2 and 3 swapped", lambda k, p, s: (s.__setitem__(2, public_signals[3]), s.__setitem__(3, public_signals[2])))
  mutated("public signal 0 plus the group order r (non-canonical alias)", lambda k, p, s: s.__setitem__(0, str(int(s[0]) + curve_order)))
  mutated("public signal written with a leading zero", lambda k, p, s: s.__setitem__(0, "0" + s[0]))
  mutated("public signal written as a negative number", lambda k, p, s: s.__setitem__(0, str(int(s[0]) - curve_order)))
  mutated("pi_a x coordinate incremented (off the curve)", lambda k, p, s: p["pi_a"].__setitem__(0, str(int(p["pi_a"][0]) + 1)))
  mutated("pi_a replaced by pi_a + G1 (valid point, wrong value)", lambda k, p, s: p.__setitem__("pi_a", g1_point_to_snarkjs_json(
    add((FQ(int(p["pi_a"][0])), FQ(int(p["pi_a"][1])), FQ.one()), G1))))
  mutated("pi_a x coordinate plus the field modulus (non-canonical alias)",
          lambda k, p, s: p["pi_a"].__setitem__(0, str(int(p["pi_a"][0]) + field_modulus)))
  mutated("pi_a replaced by the point at infinity", lambda k, p, s: p.__setitem__("pi_a", ["0", "1", "0"]))
  bad_g2_point = find_point_on_the_twist_curve_outside_the_prime_order_subgroup(random_generator)
  mutated("pi_b replaced by a twist-curve point outside the prime-order subgroup",
          lambda k, p, s: p.__setitem__("pi_b", g2_point_to_snarkjs_json(bad_g2_point)))
  mutated("pi_b with real and imaginary parts swapped",
          lambda k, p, s: p.__setitem__("pi_b", [[p["pi_b"][0][1], p["pi_b"][0][0]], [p["pi_b"][1][1], p["pi_b"][1][0]], ["1", "0"]]))
  mutated("pi_c negated", lambda k, p, s: p.__setitem__("pi_c", g1_point_to_snarkjs_json(
    neg((FQ(int(p["pi_c"][0])), FQ(int(p["pi_c"][1])), FQ.one())))))
  mutated("one public signal removed", lambda k, p, s: s.pop())
  mutated("one extra public signal appended", lambda k, p, s: s.append("1"))
  mutated("IC[1] of the verification key replaced by the G1 generator", lambda k, p, s: k["IC"].__setitem__(1, g1_point_to_snarkjs_json(G1)))
  mutated("proof protocol name changed to plonk", lambda k, p, s: p.__setitem__("protocol", "plonk"))
  mutated("verification key of a different circuit", lambda k, p, s: (k.clear(), k.update(copy.deepcopy(other_circuit_verification_key))))
  mutated("verification key curve name changed", lambda k, p, s: k.__setitem__("curve", "bls12381"))
  return cases, bad_g2_point


def main():
  print("=== Phase -1 GROTH16 PURE PYTHON VERIFIER test ===")
  check_count = 5
  random_generator = random.Random(RANDOM_SEED)
  WORKING_DIRECTORY.mkdir(parents=True, exist_ok=True)
  verifier_under_test = PurePythonGroth16ProofVerifierUsingPyEcc()
  field_prime = 21888242871839275222246405745257275088548364400416034343698204186575808495617

  ptau = toolchain.ensure_prepared_public_powers_of_tau(12)
  compiled = toolchain.compile_circuit_with_circom2(
    PROJECT_ROOT / "prototypes" / "p1_4_groth16_verifier" / "verifier_test_circuit_with_five_public_signals.circom", WORKING_DIRECTORY, "verifiertest")
  setup = toolchain.groth16_development_setup(Path(compiled["r1cs_path"]), Path(ptau["prepared_file"]), WORKING_DIRECTORY, "verifiertest")
  verification_key = json.load(open(setup["verification_key_path"]))
  print(f"      circuit constraints: {compiled['constraint_count']}; nPublic in verification key: {verification_key['nPublic']}")
  other_circuit_verification_key = json.load(open(toolchain.BUILD_DIRECTORY / "p1_1_toolchain" / "smoke_verification_key.json"))

  print_check_banner(1, check_count, f"snarkjs (oracle) accepts {NUMBER_OF_VALID_PROOFS} valid proofs")
  valid_cases = []
  for case_index in range(NUMBER_OF_VALID_PROOFS):
    input_values = {"public_input_a": str(random_generator.randrange(field_prime)), "public_input_b": str(random_generator.randrange(field_prime)),
                    "public_input_c": str(random_generator.randrange(field_prime)), "private_input_d": str(random_generator.randrange(field_prime))}
    input_path = WORKING_DIRECTORY / f"valid_{case_index}_input.json"
    input_path.write_text(json.dumps(input_values))
    proved = toolchain.prove_with_snarkjs_and_return_measurements(
      Path(compiled["wasm_path"]), Path(setup["zkey_path"]), input_path, WORKING_DIRECTORY, f"valid_{case_index}")
    verdict = toolchain.verify_with_snarkjs(Path(setup["verification_key_path"]), Path(proved["public_signals_path"]), Path(proved["proof_path"]), f"valid_{case_index}")
    print(f"      valid proof {case_index}: snarkjs verdict {verdict['verdict_is_valid']}")
    if not (verdict["verdict_is_valid"] is True):
      raise AssertionError(f"snarkjs rejected valid proof {case_index}: the oracle or the proving step is broken: {verdict['raw_text_tail']}")
    valid_cases.append((json.load(open(proved["proof_path"])), json.load(open(proved["public_signals_path"])), verdict["verify_wall_seconds"]))
  print("      PASS")

  print_check_banner(2, check_count, "our verifier accepts all valid proofs")
  python_verification_seconds = []
  for case_index, (proof, public_signals, _) in enumerate(valid_cases):
    started = time.perf_counter()
    outcome = verifier_under_test.verify_groth16_proof_given_in_snarkjs_json_form(verification_key, proof, public_signals)
    python_verification_seconds.append(time.perf_counter() - started)
    print(f"      valid proof {case_index}: ours {outcome.proof_is_valid_for_this_verification_key_and_these_public_signals} "
          f"({python_verification_seconds[-1]:.2f} s) {outcome.reason_for_rejection_or_none_when_valid or ''}")
    if not (outcome.proof_is_valid_for_this_verification_key_and_these_public_signals is True):
      raise AssertionError(f"our verifier rejected valid proof {case_index}: {outcome.reason_for_rejection_or_none_when_valid}")
  print("      PASS")

  print_check_banner(3, check_count, "our verifier rejects every mutated case (snarkjs verdicts reported alongside)")
  first_proof, first_public_signals, _ = valid_cases[0]
  mutation_cases, bad_g2_point = build_mutation_cases(
    verification_key, first_proof, first_public_signals, other_circuit_verification_key, random_generator)
  accepted_by_us = []
  snarkjs_verdicts = {}
  for case_number, (name, case_key, case_proof, case_signals) in enumerate(mutation_cases):
    key_path = WORKING_DIRECTORY / f"mutation_{case_number}_vkey.json"
    proof_path = WORKING_DIRECTORY / f"mutation_{case_number}_proof.json"
    signals_path = WORKING_DIRECTORY / f"mutation_{case_number}_public.json"
    key_path.write_text(json.dumps(case_key))
    proof_path.write_text(json.dumps(case_proof))
    signals_path.write_text(json.dumps(case_signals))
    snarkjs_verdicts[name] = toolchain.verify_with_snarkjs(key_path, signals_path, proof_path, f"mutation_{case_number}")["verdict_is_valid"]
    outcome = verifier_under_test.verify_groth16_proof_given_in_snarkjs_json_form(case_key, case_proof, case_signals)
    ours_accepts = outcome.proof_is_valid_for_this_verification_key_and_these_public_signals
    print(f"      {case_number + 1:2d}. {name}: ours={'ACCEPT' if ours_accepts else 'reject'} snarkjs={'ACCEPT' if snarkjs_verdicts[name] else 'reject'}"
          f"  ({outcome.reason_for_rejection_or_none_when_valid})")
    if ours_accepts:
      accepted_by_us.append(name)
  snarkjs_accepted_but_we_reject = [name for name, verdict in snarkjs_verdicts.items() if verdict]
  print(f"      cases: {len(mutation_cases)}; accepted by our verifier: {len(accepted_by_us)}; "
        f"accepted by snarkjs (we are stricter there): {len(snarkjs_accepted_but_we_reject)}")
  if not (len(accepted_by_us) == 0):
    raise AssertionError(f"our verifier ACCEPTED invalid cases: {accepted_by_us}")
  print("      PASS")

  print_check_banner(4, check_count, "the 'outside the subgroup' point really is outside the subgroup")
  is_outside = not (multiply(bad_g2_point, curve_order)[2] == FQ2.zero()) and is_on_curve(bad_g2_point, b2)
  print(f"      on the twist curve and curve_order * point != infinity: {is_outside}")
  if not (is_outside):
    raise AssertionError("the constructed G2 point is inside the subgroup or off the curve: the case does not test what it claims")
  print("      PASS")

  print_check_banner(5, check_count, "speed (reported, not gated)")
  print(f"      our verification: {min(python_verification_seconds):.2f}-{max(python_verification_seconds):.2f} s per proof (pure Python, py_ecc)")
  print(f"      snarkjs verification (node start-up included): {min(case[2] for case in valid_cases):.2f}-{max(case[2] for case in valid_cases):.2f} s per proof")

  artifact_path = toolchain.write_evidence_json("phase_m1_4_groth16_python_verifier", {
    "valid_proofs_accepted_by_snarkjs_and_by_us": NUMBER_OF_VALID_PROOFS, "mutation_cases": len(mutation_cases),
    "mutation_cases_accepted_by_us": len(accepted_by_us), "snarkjs_verdict_is_valid_by_mutation_case": snarkjs_verdicts,
    "python_verification_seconds_per_valid_proof": python_verification_seconds, "public_signal_count": verification_key["nPublic"],
    "circuit_constraints": compiled["constraint_count"], "random_seed": RANDOM_SEED})
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE -1 GROTH16 PURE PYTHON VERIFIER CHECKS PASS ===")


if __name__ == "__main__":
  main()
