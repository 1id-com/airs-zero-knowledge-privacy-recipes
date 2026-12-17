"""Prototype P-3.1: how big is the R4 "Speed Limit" circuit at list depth 20, and which powers of tau does it need? (Measures only; the relation is checked later by gate C3.1.)

Compiles r4_speed_limit_numbered_tickets_tree_depth_20_prototype.circom with circom 2 at --O2 under the guardrails and prints the counts that snarkjs reports.
Usage: .venv312/bin/python prototypes/p3_1_r4_speed_limit_circuit/measure_r4_circuit_size.py
"""
import math
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402

compiled = toolchain.compile_circuit_with_circom2(
  PROJECT_ROOT / "prototypes" / "p3_1_r4_speed_limit_circuit" / "r4_speed_limit_numbered_tickets_tree_depth_20_prototype.circom",
  PROJECT_ROOT / "build" / "circuits" / "r4_speed_limit_prototype", "r4_speed_limit_prototype", extra_circom_flags=["--O2"])
needed_domain_size = compiled["constraint_count"] + compiled["public_input_count"] + compiled["output_count"] + 1
exponent = max(8, math.ceil(math.log2(needed_domain_size)))
print("R4 prototype (depth 20, 32-bit limit):", {key: compiled[key] for key in ("constraint_count", "wire_count", "public_input_count", "private_input_count", "output_count")})
print(f"compile {compiled['compile_wall_seconds']:.1f} s, peak {compiled['compile_peak_rss_megabytes']} MB; domain size needed {needed_domain_size} -> powers of tau 2^{exponent} (the R1 and R2 keys use 2^13 = 8192)")
