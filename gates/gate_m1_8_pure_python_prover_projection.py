"""Phase -1 gate P-1.8 PURE-PYTHON PROVER PROJECTION (reported only) -- what would a Groth16 prover written in pure Python cost?
RUN PRECONDITIONS: project virtualenv python (.venv312/bin/python) with py_ecc. No network, no node. Reads earlier evidence files if present.

Case: fork F2 asks whether Phase A may keep proving in snarkjs (through the Node worker, gate P-1.7) or whether a pure-Python prover is a
realistic Phase B. This gate does NOT build a prover. It times the three operations that dominate Groth16 proving -- elliptic-curve scalar
multiplication / multi-scalar multiplication (MSM) on BN254 G1 and G2, and the number-theoretic FFT over the scalar field -- using py_ecc
(8.0.0, optimized Jacobian coordinates) and a Pippenger MSM and an FFT written here, and projects the prover time from the formula below.

Checks -- GATED (sanity of the measured primitives, so no number is reported from broken code) vs REPORTED:
  1. GATED: our Pippenger G1 MSM equals the naive sum of scalar multiplications on 24 points; our G2 MSM likewise on 12 points.
  2. GATED: our FFT of size 16 equals the naive discrete Fourier transform, and inverse(FFT(x)) == x at size 4096.
  3. REPORTED: milliseconds per G1 scalar multiplication, G2 scalar multiplication, G1 point addition; seconds for a 1024-point G1 MSM,
     a 256-point G2 MSM and a 4096-point FFT.
  4. REPORTED: the projection (formula below) for the depth-20 R1 circuit and, when the evidence exists, the R8 circuits.

PROJECTION FORMULA (an estimate, written down so that it can be criticised):
  T_prove ~= T_witness + 7 * T_FFT(domain) + MSM_G1(nVars) [A] + MSM_G1(nVars) [B in G1] + MSM_G2(nVars) [B in G2]
             + MSM_G1(nVars - nPublic - 1) [C] + MSM_G1(domain) [H]   (G1 points in total: 2*nVars + (nVars - nPublic - 1) + domain)
  with nVars = number of wires, domain = next power of two >= constraints + public signals + 1, and a MSM of n points costing
  T_MSM(1024) * (n / 1024) (linear scaling is an UPPER bound for Pippenger). T_witness is taken from the wasm witness time already
  measured (a pure-Python witness evaluator is not built or estimated: it is a lower bound that this projection ignores).

Artifact: evidence/phase_m1_8_pure_python_prover_projection.json
Approximate runtime: 60 seconds.
"""
import json
import random
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
from py_ecc.optimized_bn128 import G1, G2, Z1, Z2, add, curve_order, multiply, normalize  # noqa: E402

RANDOM_SEED = 20261215
FIELD_ORDER = curve_order
# 5 is a primitive root of the BN254 scalar field's multiplicative group; 2-adicity of r - 1 is 28
PRIMITIVE_ROOT_OF_THE_SCALAR_FIELD = 5


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def pippenger_multi_scalar_multiplication(points, scalars, window_bits, zero_point):
  maximum_bits = max(scalar.bit_length() for scalar in scalars) if scalars else 0
  number_of_windows = (maximum_bits + window_bits - 1) // window_bits
  window_results = []
  for window_index in range(number_of_windows):
    buckets = [zero_point] * (1 << window_bits)
    shift = window_index * window_bits
    for point, scalar in zip(points, scalars):
      bucket_index = (scalar >> shift) & ((1 << window_bits) - 1)
      if bucket_index:
        buckets[bucket_index] = add(buckets[bucket_index], point)
    running_sum = zero_point
    window_total = zero_point
    for bucket_index in range((1 << window_bits) - 1, 0, -1):
      running_sum = add(running_sum, buckets[bucket_index])
      window_total = add(window_total, running_sum)
    window_results.append(window_total)
  result = zero_point
  for window_total in reversed(window_results):
    for _ in range(window_bits):
      result = add(result, result)
    result = add(result, window_total)
  return result


def points_equal(first, second):
  def affine(point):
    return None if point[2] == point[2].zero() else normalize(point)
  return affine(first) == affine(second)


def number_theoretic_transform(values, root_of_unity):
  size = len(values)
  values = list(values)
  # bit reversal permutation
  bit_count = size.bit_length() - 1
  for index in range(size):
    reversed_index = int(format(index, f"0{bit_count}b")[::-1], 2) if bit_count else 0
    if reversed_index > index:
      values[index], values[reversed_index] = values[reversed_index], values[index]
  length = 2
  while length <= size:
    step_root = pow(root_of_unity, size // length, FIELD_ORDER)
    for block_start in range(0, size, length):
      twiddle = 1
      half = length // 2
      for offset in range(half):
        even = values[block_start + offset]
        odd = values[block_start + offset + half] * twiddle % FIELD_ORDER
        values[block_start + offset] = (even + odd) % FIELD_ORDER
        values[block_start + offset + half] = (even - odd) % FIELD_ORDER
        twiddle = twiddle * step_root % FIELD_ORDER
    length *= 2
  return values


def root_of_unity_of_order(size):
  return pow(PRIMITIVE_ROOT_OF_THE_SCALAR_FIELD, (FIELD_ORDER - 1) // size, FIELD_ORDER)


def main():
  print("=== Phase -1 PURE-PYTHON PROVER PROJECTION (reported only) ===")
  check_count = 4
  random_generator = random.Random(RANDOM_SEED)

  print_check_banner(1, check_count, "sanity: our MSMs equal naive sums of scalar multiplications")
  g1_points = []
  current = G1
  for _ in range(24):
    g1_points.append(current)
    current = multiply(current, 7919)
  g1_scalars = [random_generator.randrange(FIELD_ORDER) for _ in range(24)]
  naive_g1 = Z1
  for point, scalar in zip(g1_points, g1_scalars):
    naive_g1 = add(naive_g1, multiply(point, scalar))
  g1_msm_equals_naive = points_equal(pippenger_multi_scalar_multiplication(g1_points, g1_scalars, 6, Z1), naive_g1)
  g2_points = []
  current = G2
  for _ in range(12):
    g2_points.append(current)
    current = multiply(current, 7919)
  g2_scalars = [random_generator.randrange(FIELD_ORDER) for _ in range(12)]
  naive_g2 = Z2
  for point, scalar in zip(g2_points, g2_scalars):
    naive_g2 = add(naive_g2, multiply(point, scalar))
  g2_msm_equals_naive = points_equal(pippenger_multi_scalar_multiplication(g2_points, g2_scalars, 6, Z2), naive_g2)
  print(f"      G1 MSM equals naive: {g1_msm_equals_naive}; G2 MSM equals naive: {g2_msm_equals_naive}")
  if not (g1_msm_equals_naive and g2_msm_equals_naive):
    raise AssertionError("our Pippenger MSM disagrees with the naive sum")
  print("      PASS")

  print_check_banner(2, check_count, "sanity: FFT equals the naive DFT at size 16 and inverts at size 4096")
  small_values = [random_generator.randrange(FIELD_ORDER) for _ in range(16)]
  small_root = root_of_unity_of_order(16)
  naive_dft = [sum(small_values[j] * pow(small_root, i * j, FIELD_ORDER) for j in range(16)) % FIELD_ORDER for i in range(16)]
  fft_equals_naive = number_theoretic_transform(small_values, small_root) == naive_dft
  big_values = [random_generator.randrange(FIELD_ORDER) for _ in range(4096)]
  big_root = root_of_unity_of_order(4096)
  started = time.perf_counter()
  transformed = number_theoretic_transform(big_values, big_root)
  fft_4096_seconds = time.perf_counter() - started
  restored = [value * pow(4096, -1, FIELD_ORDER) % FIELD_ORDER for value in number_theoretic_transform(transformed, pow(big_root, -1, FIELD_ORDER))]
  fft_inverts = restored == big_values
  print(f"      FFT equals naive DFT (size 16): {fft_equals_naive}; inverse(FFT(x)) == x (size 4096): {fft_inverts}")
  if not (fft_equals_naive and fft_inverts):
    raise AssertionError("our FFT is wrong")
  print("      PASS")

  print_check_banner(3, check_count, "timings (reported)")
  scalars_for_timing = [random_generator.randrange(FIELD_ORDER) for _ in range(20)]
  started = time.perf_counter()
  for scalar in scalars_for_timing:
    multiply(G1, scalar)
  g1_scalar_multiplication_milliseconds = (time.perf_counter() - started) / len(scalars_for_timing) * 1000
  started = time.perf_counter()
  for scalar in scalars_for_timing[:10]:
    multiply(G2, scalar)
  g2_scalar_multiplication_milliseconds = (time.perf_counter() - started) / 10 * 1000
  point_a, point_b = multiply(G1, 12345), multiply(G1, 67890)
  started = time.perf_counter()
  for _ in range(2000):
    add(point_a, point_b)
  g1_addition_microseconds = (time.perf_counter() - started) / 2000 * 1e6
  base_points_1024 = []
  current = G1
  for _ in range(1024):
    base_points_1024.append(current)
    current = add(current, G1)
  scalars_1024 = [random_generator.randrange(FIELD_ORDER) for _ in range(1024)]
  started = time.perf_counter()
  pippenger_multi_scalar_multiplication(base_points_1024, scalars_1024, 8, Z1)
  g1_msm_1024_seconds = time.perf_counter() - started
  base_points_g2_256 = []
  current = G2
  for _ in range(256):
    base_points_g2_256.append(current)
    current = add(current, G2)
  scalars_256 = [random_generator.randrange(FIELD_ORDER) for _ in range(256)]
  started = time.perf_counter()
  pippenger_multi_scalar_multiplication(base_points_g2_256, scalars_256, 6, Z2)
  g2_msm_256_seconds = time.perf_counter() - started
  g2_msm_per_point_seconds = g2_msm_256_seconds / 256
  g1_msm_per_point_seconds = g1_msm_1024_seconds / 1024
  print(f"      G1 scalar multiplication {g1_scalar_multiplication_milliseconds:.2f} ms; G2 {g2_scalar_multiplication_milliseconds:.2f} ms; "
        f"G1 addition {g1_addition_microseconds:.1f} us")
  print(f"      G1 MSM of 1024 points {g1_msm_1024_seconds:.2f} s ({g1_msm_per_point_seconds * 1000:.2f} ms per point); "
        f"G2 MSM of 256 points {g2_msm_256_seconds:.2f} s ({g2_msm_per_point_seconds * 1000:.2f} ms per point); FFT of 4096 values {fft_4096_seconds:.3f} s")

  print_check_banner(4, check_count, "projection (formula in this file's header)")

  def projected_prove_seconds(wire_count, constraint_count, public_signal_count, witness_seconds):
    domain = 1
    while domain < constraint_count + public_signal_count + 1:
      domain *= 2
    fft_seconds = fft_4096_seconds * (domain / 4096) * (max(domain.bit_length() - 1, 1) / 12)
    return (witness_seconds + 7 * fft_seconds + 2 * wire_count * g1_msm_per_point_seconds + wire_count * g2_msm_per_point_seconds
            + (wire_count - public_signal_count - 1) * g1_msm_per_point_seconds + domain * g1_msm_per_point_seconds), domain

  projections = {}
  evidence_dir = toolchain.EVIDENCE_DIRECTORY
  r1_evidence_path = evidence_dir / "phase_m1_5_r1_size_circuit_cost_and_time.json"
  if r1_evidence_path.exists():
    r1_evidence = json.load(open(r1_evidence_path))
    measured = r1_evidence["o2_measurements"]["depth_20_O2"]
    wire_count = measured.get("wires", measured["constraints"] + 22)  # +22 is the observed wires - constraints gap of this circuit when "wires" is absent
    seconds, domain = projected_prove_seconds(wire_count, measured["constraints"], 4, measured["witness_seconds"])
    projections["R1 depth 20 (O2)"] = {"constraints": measured["constraints"], "domain": domain, "projected_pure_python_prove_seconds": seconds,
                                       "snarkjs_prove_wall_seconds_measured": measured["prove_wall_seconds"]}
  r8_evidence_path = evidence_dir / "phase_m1_6_r8_marks_sum_capacity.json"
  if r8_evidence_path.exists():
    r8_evidence = json.load(open(r8_evidence_path))
    for capacity, constraints in r8_evidence["constraints_by_capacity"].items():
      measured = r8_evidence["measurements_by_capacity"].get(capacity)
      wire_count = r8_evidence.get("wires_by_capacity", {}).get(capacity, constraints + 300)  # fallback: observed gap of about 300 for R8 at 16..64 marks
      seconds, domain = projected_prove_seconds(wire_count, constraints, 14, measured["witness_seconds"] if measured else 1.0)
      projections[f"R8 {capacity} marks (O2)"] = {
        "constraints": constraints, "domain": domain, "projected_pure_python_prove_seconds": seconds,
        "snarkjs_prove_wall_seconds_measured": measured["prove_wall_seconds"] if measured else None}
  for name, projection in projections.items():
    measured_text = f"{projection['snarkjs_prove_wall_seconds_measured']:.1f} s" if projection["snarkjs_prove_wall_seconds_measured"] is not None else "not measured"
    print(f"      {name}: {projection['constraints']} constraints, domain {projection['domain']}: projected pure-Python prove {projection['projected_pure_python_prove_seconds']:.0f} s "
          f"({projection['projected_pure_python_prove_seconds'] / 60:.1f} min) single process; snarkjs measured: {measured_text}")
  if not (projections):
    print("      (no earlier evidence files found: run gates P-1.5 and P-1.6 first to obtain the circuit sizes)")

  artifact_path = toolchain.write_evidence_json("phase_m1_8_pure_python_prover_projection", {
    "g1_scalar_multiplication_milliseconds": g1_scalar_multiplication_milliseconds, "g2_scalar_multiplication_milliseconds": g2_scalar_multiplication_milliseconds,
    "g1_addition_microseconds": g1_addition_microseconds, "g1_msm_1024_points_seconds": g1_msm_1024_seconds,
    "g2_msm_256_points_seconds": g2_msm_256_seconds, "fft_4096_seconds": fft_4096_seconds, "projections": projections,
    "formula": "T_prove ~= T_witness + 7*FFT(domain) + 2*MSM_G1(nVars) + MSM_G2(nVars) + MSM_G1(nVars - nPublic - 1) + MSM_G1(domain); MSM linear in n (upper bound)",
    "random_seed": RANDOM_SEED})
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE -1 PURE-PYTHON PROVER PROJECTION CHECKS PASS ===")


if __name__ == "__main__":
  main()
