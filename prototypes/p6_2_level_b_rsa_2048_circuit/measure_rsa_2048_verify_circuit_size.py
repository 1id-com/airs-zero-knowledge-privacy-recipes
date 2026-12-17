"""Prototype P-6.2, step 1: how big is the zk-email RSA verification circuit ALONE (RSASSA-PKCS1-v1_5 with SHA-256, public exponent 65537, 17 limbs of 121 bits), can the WebAssembly circom2 of this
project compile it, how long does that take, how much memory, and which powers of tau would a proving key need? (Measures only; the RSA variant of Level B is designed after this number is known.)

Usage: .venv312/bin/python prototypes/p6_2_level_b_rsa_2048_circuit/measure_rsa_2048_verify_circuit_size.py [--optimization O1|O2]
"""
import argparse
import math
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--optimization", choices=["O0", "O1", "O2"], default="O2")
arguments = parser.parse_args()
compiled = toolchain.compile_circuit_with_circom2(
  PROJECT_ROOT / "prototypes" / "p6_2_level_b_rsa_2048_circuit" / "rsa_2048_pkcs1_v1_5_sha256_verify_alone_prototype.circom",
  PROJECT_ROOT / "build" / "circuits" / f"rsa_2048_verify_alone_{arguments.optimization}", f"rsa_2048_verify_alone_{arguments.optimization}", extra_circom_flags=[f"--{arguments.optimization}"])
needed_domain_size = compiled["constraint_count"] + compiled["public_input_count"] + compiled["output_count"] + 1
exponent = max(8, math.ceil(math.log2(needed_domain_size)))
print(f"RSA-2048 verify alone ({arguments.optimization}):", {key: compiled[key] for key in ("constraint_count", "wire_count", "public_input_count", "private_input_count", "output_count")})
print(f"compile {compiled['compile_wall_seconds']:.1f} s, peak {compiled['compile_peak_rss_megabytes']} MB; domain size needed {needed_domain_size} -> powers of tau 2^{exponent}")
toolchain.write_evidence_json(f"prototype_p6_2_rsa_2048_verify_alone_{arguments.optimization}", {
  "circuit": {key: compiled[key] for key in ("constraint_count", "wire_count", "public_input_count", "private_input_count", "output_count")},
  "needed_powers_of_tau_exponent": exponent, "compile_wall_seconds": compiled["compile_wall_seconds"], "compile_peak_rss_megabytes": compiled["compile_peak_rss_megabytes"],
  "optimization": arguments.optimization, "source": "zkemail/zk-email-verify packages/circuits/lib/rsa.circom (shallow clone, in build/third_party)"})
