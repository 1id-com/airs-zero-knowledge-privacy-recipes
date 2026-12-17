"""Phase 0 gate H0.4 SHARED DEFINITIONS -- the Python library and the JavaScript library read the same spec/ files and derive identical values from them.
RUN PRECONDITIONS: `npm ci` done (make build); project virtualenv python (.venv312/bin/python). No network.

Case (PHASE_GATES H0.4): `spec/*.json` is the single source for labels, field constants and error codes. Both languages load it; this gate shows that the
values each derives from it are identical: the SHA-256 of every spec file, the field element of every label, and the field and curve constants.

Checks -- GATED vs REPORTED:
  1. exact file set: GATED -- spec/ holds exactly the seven expected .json files (a missing or extra file is noticed). The seventh,
     recipes_circuits_and_presentation_formats.json, was added deliberately in Phase 2 (decision F25); the set is still fixed and any further change must be deliberate.
  2. identical derived values: GATED -- what the Python library derives equals what the JavaScript library derives, key by key (0 differences).
  3. independent label computation: GATED -- each label field element equals int.from_bytes(label_text.encode('ascii'), 'big') computed HERE from the raw
     JSON text, in both libraries; each label is at most 31 octets.
  4. independent constants: GATED -- the field and curve constants each library derived equal the numbers read straight from the raw JSON file by this gate.
  5. negative control (label): GATED -- a copy of spec/ with ONE label text changed makes the JavaScript library derive a different label value than Python
     derives from the real spec/, and the comparison reports it.
  6. negative control (file): GATED -- a copy of spec/ with one byte of protocol_conventions.json changed gives a different file SHA-256 in JavaScript.

Artifact: evidence/phase_h0_4_shared_definitions.json
Approximate runtime: 3 s.
"""
import json
import shutil
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import cross_language_parity_tools as parity  # noqa: E402
import dev_toolchain as toolchain  # noqa: E402

SPECIFICATION_DIRECTORY = PROJECT_ROOT / "spec"
EXPECTED_SPECIFICATION_FILE_NAMES = sorted([
  "bn254_scalar_field_and_baby_jubjub_constants.json", "error_codes.json", "hash_domain_separation_labels.json", "poseidon_bn254_parameters.json",
  "poseidon_bn254_round_constants_and_mds_matrices_from_circomlibjs_0_1_7.json", "protocol_conventions.json", "recipes_circuits_and_presentation_formats.json"])
ENVIRONMENT_VARIABLE_THAT_OVERRIDES_THE_SPECIFICATION_DIRECTORY = "AIRS_ZKPR_SPECIFICATION_DIRECTORY"


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def describe_differences_between_derived_values(python_values, javascript_values):
  differences = []
  for top_level_key in sorted(set(python_values) | set(javascript_values)):
    if python_values.get(top_level_key) != javascript_values.get(top_level_key):
      differences.append(top_level_key)
      if isinstance(python_values.get(top_level_key), dict) and isinstance(javascript_values.get(top_level_key), dict):
        for inner_key in sorted(set(python_values[top_level_key]) | set(javascript_values[top_level_key])):
          if python_values[top_level_key].get(inner_key) != javascript_values[top_level_key].get(inner_key):
            differences.append(f"{top_level_key}.{inner_key}")
  return differences


def main():
  check_count = 6
  python_values = parity.run_batch_on_the_python_library("derived_specification_values", {})
  javascript_values = parity.run_batch_on_the_javascript_library("derived_specification_values", {})

  print_check_banner(1, check_count, "spec/ holds exactly the expected seven files")
  actual_names = sorted(path.name for path in SPECIFICATION_DIRECTORY.glob("*.json"))
  print(f"      files: {actual_names}")
  if actual_names != EXPECTED_SPECIFICATION_FILE_NAMES:
    raise AssertionError(f"the set of spec files changed: expected {EXPECTED_SPECIFICATION_FILE_NAMES}, found {actual_names}")
  if sorted(python_values["specification_file_sha256_by_name"]) != EXPECTED_SPECIFICATION_FILE_NAMES:
    raise AssertionError("the Python library did not fingerprint exactly the expected files")
  print("      PASS")

  print_check_banner(2, check_count, "Python and JavaScript derive identical values (file hashes, labels, constants, protocol identifier)")
  differences = describe_differences_between_derived_values(python_values, javascript_values)
  print(f"      sha256 values compared: {len(python_values['specification_file_sha256_by_name'])}; label values: {len(python_values['label_field_elements_by_name'])}; "
        f"constants: {len(python_values['constants'])}; differences: {len(differences)}")
  if differences:
    raise AssertionError(f"the two libraries derived different values for: {differences}")
  if len(python_values["label_field_elements_by_name"]) < 5:
    raise AssertionError("fewer than the five labels of release 0.1.0 were derived")
  print("      PASS")

  print_check_banner(3, check_count, "each label equals int.from_bytes(label_text, big) computed here from the raw JSON, in both libraries")
  labels_document = json.loads((SPECIFICATION_DIRECTORY / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))
  for entry in labels_document["labels"]:
    label_octets = entry["label_text"].encode("ascii")
    if not (1 <= len(label_octets) <= 31):
      raise AssertionError(f"label {entry['name']} is {len(label_octets)} octets; it must be 1..31")
    independent_value = str(int.from_bytes(label_octets, "big"))
    for side_name, values in (("python", python_values), ("javascript", javascript_values)):
      if values["label_field_elements_by_name"].get(entry["name"]) != independent_value:
        raise AssertionError(f"{side_name} derived {values['label_field_elements_by_name'].get(entry['name'])} for label {entry['name']}; expected {independent_value}")
    print(f"      {entry['name']:20s} = {independent_value}")
  print("      PASS")

  print_check_banner(4, check_count, "field and curve constants equal the numbers in the raw JSON file, in both libraries")
  raw_constants = json.loads((SPECIFICATION_DIRECTORY / "bn254_scalar_field_and_baby_jubjub_constants.json").read_text(encoding="utf-8"))
  expected_constants = {
    "bn254_scalar_field_prime": str(int(raw_constants["bn254_scalar_field_prime_p"])), "baby_jubjub_a": str(int(raw_constants["baby_jubjub_a"])),
    "baby_jubjub_d": str(int(raw_constants["baby_jubjub_d"])), "baby_jubjub_full_group_order": str(int(raw_constants["baby_jubjub_full_group_order"])),
    "baby_jubjub_prime_subgroup_order_l": str(int(raw_constants["baby_jubjub_prime_subgroup_order_l"])), "baby_jubjub_cofactor": str(int(raw_constants["baby_jubjub_cofactor"]))}
  for side_name, values in (("python", python_values), ("javascript", javascript_values)):
    for key, expected in expected_constants.items():
      if values["constants"][key] != expected:
        raise AssertionError(f"{side_name} constant {key} is {values['constants'][key]}; the raw file says {expected}")
  print(f"      {len(expected_constants)} constants x 2 libraries agree with the raw file")
  print("      PASS")

  with tempfile.TemporaryDirectory(prefix="airs_zkpr_h0_4_") as temporary_directory_name:
    modified_directory = Path(temporary_directory_name) / "spec"
    shutil.copytree(SPECIFICATION_DIRECTORY, modified_directory)
    modified_labels = json.loads((modified_directory / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))
    modified_labels["labels"][0]["label_text"] = modified_labels["labels"][0]["label_text"][:-1] + "X"
    (modified_directory / "hash_domain_separation_labels.json").write_text(json.dumps(modified_labels, indent=1), encoding="utf-8")
    environment = {ENVIRONMENT_VARIABLE_THAT_OVERRIDES_THE_SPECIFICATION_DIRECTORY: str(modified_directory)}

    print_check_banner(5, check_count, "negative control: a changed label text is detected by the comparison")
    javascript_values_from_modified_spec = parity.run_batch_on_the_javascript_library("derived_specification_values", {}, extra_environment_variables=environment)
    changed_name = labels_document["labels"][0]["name"]
    differences_with_modified_label = describe_differences_between_derived_values(python_values, javascript_values_from_modified_spec)
    print(f"      differences reported: {differences_with_modified_label}")
    if f"label_field_elements_by_name.{changed_name}" not in differences_with_modified_label:
      raise AssertionError("negative control failed: the changed label was not reported as a difference")
    print("      PASS")

    print_check_banner(6, check_count, "negative control: one changed byte in a spec file changes its SHA-256 as seen by JavaScript")
    conventions_path = modified_directory / "protocol_conventions.json"
    conventions_text = conventions_path.read_text(encoding="utf-8")
    conventions_path.write_text(conventions_text.replace("airs-zkpr-v1", "airs-zkpr-v2", 1), encoding="utf-8")
    javascript_values_with_changed_file = parity.run_batch_on_the_javascript_library("derived_specification_values", {}, extra_environment_variables=environment)
    differences_with_changed_file = describe_differences_between_derived_values(python_values, javascript_values_with_changed_file)
    print(f"      differences reported: {differences_with_changed_file}")
    if "specification_file_sha256_by_name.protocol_conventions.json" not in differences_with_changed_file:
      raise AssertionError("negative control failed: the changed file was not reported as a difference")
    print("      PASS")

  artifact_path = toolchain.write_evidence_json("phase_h0_4_shared_definitions", {
    "specification_file_sha256_by_name": python_values["specification_file_sha256_by_name"],
    "label_field_elements_by_name": python_values["label_field_elements_by_name"],
    "differences_between_python_and_javascript": len(differences), "negative_controls_detected": 2})
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 0 SHARED DEFINITIONS (H0.4) CHECKS PASS ===")


if __name__ == "__main__":
  main()
