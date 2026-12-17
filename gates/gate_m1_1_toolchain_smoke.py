"""Phase -1 gate P-1.1 TOOLCHAIN SMOKE test -- the pinned Phase A toolchain works end to end and rejects a tampered statement.
RUN PRECONDITIONS: `npm install` done in the project root (node_modules present); network access to the public
powers-of-tau mirror on the first run (the file is cached in build/ptau afterwards). Run with the project .venv312 python.

Case: prototypes/p1_1_toolchain/smoke.circom (Poseidon of one public and one private input). Versions come from the
installed packages themselves (read below), not from this file.

Checks, in order -- GATED vs REPORTED:
  1. versions: REPORTED -- exact installed versions of circom2, circomlib, snarkjs.
  2. compile: GATED -- compile exits 0 and the constraint count is between 100 and 1000 (a Poseidon(2) is about 240;
     the band exists only to catch an empty or wrong circuit).
  3. honest proof: GATED -- snarkjs (an implementation independent of our code) verifies the proof: verdict must be True.
  4. tampered statement: GATED -- the same proof against one changed public signal must NOT verify (negative control).
  5. measurements: REPORTED -- setup, witness, prove, verify wall seconds and peak memory.

Artifact: evidence/phase_m1_1_toolchain_smoke.json
Approximate runtime: 30 s the first time (ptau download and prepare for power 12), about 10 s afterwards.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import dev_toolchain as toolchain  # noqa: E402


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def read_installed_package_version(package_name):
  package_json_path = toolchain.PROJECT_ROOT / "node_modules" / package_name / "package.json"
  return json.loads(package_json_path.read_text())["version"]


def main():
  print("=== Phase -1 TOOLCHAIN SMOKE test ===")
  check_count = 5
  work_directory = toolchain.BUILD_DIRECTORY / "p1_1_toolchain"
  circuit_path = toolchain.PROJECT_ROOT / "prototypes" / "p1_1_toolchain" / "smoke.circom"

  print_check_banner(1, check_count, "installed versions (reported)")
  versions = {name: read_installed_package_version(name) for name in ("circom2", "circomlib", "snarkjs", "circomlibjs")}
  for name, version in versions.items():
    print(f"      {name} {version}")

  print_check_banner(2, check_count, "compile circuit with circom2 and count constraints")
  ptau = toolchain.ensure_prepared_public_powers_of_tau(12)
  compiled = toolchain.compile_circuit_with_circom2(circuit_path, work_directory, "smoke")
  print(f"      constraints: {compiled['constraint_count']} (band 100..1000), wires {compiled['wire_count']}, "
        f"public inputs {compiled['public_input_count']}, outputs {compiled['output_count']}")
  if not (100 <= compiled["constraint_count"] <= 1000):
    raise AssertionError(f"constraint count {compiled['constraint_count']} outside the 100..1000 band")
  print("      PASS")

  print_check_banner(3, check_count, "honest proof verifies under snarkjs")
  setup = toolchain.groth16_development_setup(
    Path(compiled["r1cs_path"]), Path(ptau["prepared_file"]), work_directory, "smoke")
  input_path = work_directory / "smoke_input.json"
  input_path.write_text(json.dumps({"public_value_a": "1", "private_value_b": "2"}))
  proved = toolchain.prove_with_snarkjs_and_return_measurements(
    Path(compiled["wasm_path"]), Path(setup["zkey_path"]), input_path, work_directory, "smoke")
  honest = toolchain.verify_with_snarkjs(
    Path(setup["verification_key_path"]), Path(proved["public_signals_path"]), Path(proved["proof_path"]), "honest")
  public_signals = json.loads(Path(proved["public_signals_path"]).read_text())
  print(f"      public signals (output first, then public input): {public_signals}")
  print(f"      snarkjs verdict: {honest['verdict_is_valid']}")
  if not (honest["verdict_is_valid"] is True):
    raise AssertionError(f"honest proof was not accepted by snarkjs: {honest['raw_text_tail']}")
  print("      PASS")

  print_check_banner(4, check_count, "tampered public signal must not verify (negative control)")
  tampered_signals = list(public_signals)
  tampered_signals[1] = str(int(tampered_signals[1]) + 1)
  tampered_path = work_directory / "smoke_public_tampered.json"
  tampered_path.write_text(json.dumps(tampered_signals))
  tampered = toolchain.verify_with_snarkjs(
    Path(setup["verification_key_path"]), tampered_path, Path(proved["proof_path"]), "tampered")
  print(f"      snarkjs verdict on tampered signal: {tampered['verdict_is_valid']}")
  if not (tampered["verdict_is_valid"] is False):
    raise AssertionError("tampered public signal was accepted: the negative control failed")
  print("      PASS")

  print_check_banner(5, check_count, "measurements (reported, not gated)")
  print(f"      setup {setup['setup_wall_seconds']:.1f} s (peak {setup['setup_peak_rss_megabytes']} MB), witness "
        f"{proved['witness_wall_seconds']:.2f} s, prove {proved['prove_wall_seconds']:.2f} s (peak {proved['prove_peak_rss_megabytes']} MB), "
        f"verify {honest['verify_wall_seconds']:.2f} s, zkey {setup['zkey_bytes']} bytes")

  artifact_path = toolchain.write_evidence_json("phase_m1_1_toolchain_smoke", {
    "versions": versions, "ptau": ptau, "compiled": compiled, "setup": setup,
    "proved": {k: v for k, v in proved.items() if k.endswith("seconds") or k.endswith("megabytes")},
    "honest_verdict": honest["verdict_is_valid"], "tampered_verdict": tampered["verdict_is_valid"],
    "public_signals": public_signals})
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE -1 TOOLCHAIN SMOKE CHECKS PASS ===")


if __name__ == "__main__":
  main()
