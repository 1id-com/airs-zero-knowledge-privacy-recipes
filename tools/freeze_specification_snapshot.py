"""Development tool (NOT released): writes and checks the FROZEN SNAPSHOT of the specification (gate C1.1).

The snapshot (vectors/frozen_specification_snapshot_for_release_0_1_0.json) records what the specification files said when release 0.1.0 was frozen.
Later edits may only ADD: a new label, a new error code, a new convention key. Changing or removing anything that was frozen changes the meaning of
published proofs, vectors and signatures, so the check reports it and the gate fails.

  python tools/freeze_specification_snapshot.py --write     deliberate act: rewrite the snapshot from the current spec/ (record why in DECISIONS.md first)
  python tools/freeze_specification_snapshot.py --check     report problems (exit 1 if any); the gate uses the same function

What is frozen, per file:
  hash_domain_separation_labels.json   every label name -> label_text (additions allowed)
  error_codes.json                     every code name (additions allowed; the `when` prose may be improved)
  protocol_conventions.json            every non-prose leaf value, by path (new keys allowed); the keys status, meaning, what_this_file_is are prose
  recipes_circuits_and_presentation_formats.json   every non-prose leaf value, by path (new recipes and new keys allowed); prose keys are skipped at any depth
  the three immutable files            sha256 of the exact bytes (poseidon parameters, poseidon constants, field and curve constants)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SPECIFICATION_DIRECTORY = PROJECT_ROOT / "spec"
SNAPSHOT_PATH = PROJECT_ROOT / "vectors" / "frozen_specification_snapshot_for_release_0_1_0.json"
IMMUTABLE_FILE_NAMES = (
  "poseidon_bn254_parameters.json", "poseidon_bn254_round_constants_and_mds_matrices_from_circomlibjs_0_1_7.json", "bn254_scalar_field_and_baby_jubjub_constants.json")
PROSE_KEYS_NOT_FROZEN = ("status", "meaning", "what_this_file_is")
# In recipes_circuits_and_presentation_formats.json the explanations are spread over several levels; these keys are prose at ANY depth (added in Phase 2, decision F25).
PROSE_KEYS_NOT_FROZEN_AT_ANY_DEPTH = ("status", "meaning", "what_this_file_is", "presentation_rules", "proof_text_encoding", "note")


def flatten_json_leaves_by_path(value: Any, path: str = "") -> Dict[str, Any]:
  if isinstance(value, dict):
    leaves: Dict[str, Any] = {}
    for key, child in value.items():
      if key in PROSE_KEYS_NOT_FROZEN and path == "":
        continue
      leaves.update(flatten_json_leaves_by_path(child, f"{path}/{key}"))
    return leaves
  if isinstance(value, list):
    leaves = {}
    for position, child in enumerate(value):
      leaves.update(flatten_json_leaves_by_path(child, f"{path}[{position}]"))
    return leaves
  return {path: value}


def flatten_json_leaves_by_path_skipping_prose_keys_at_any_depth(value: Any, path: str = "") -> Dict[str, Any]:
  if isinstance(value, dict):
    leaves: Dict[str, Any] = {}
    for key, child in value.items():
      if key in PROSE_KEYS_NOT_FROZEN_AT_ANY_DEPTH:
        continue
      leaves.update(flatten_json_leaves_by_path_skipping_prose_keys_at_any_depth(child, f"{path}/{key}"))
    return leaves
  if isinstance(value, list):
    leaves = {}
    for position, child in enumerate(value):
      leaves.update(flatten_json_leaves_by_path_skipping_prose_keys_at_any_depth(child, f"{path}[{position}]"))
    return leaves
  return {path: value}


def _read_json(specification_directory: Path, file_name: str) -> Any:
  return json.loads((specification_directory / file_name).read_text(encoding="utf-8"))


def build_snapshot_from_specification_directory(specification_directory: Path = SPECIFICATION_DIRECTORY) -> Dict[str, Any]:
  labels = _read_json(specification_directory, "hash_domain_separation_labels.json")["labels"]
  error_codes = _read_json(specification_directory, "error_codes.json")["codes"]
  return {
    "what_this_file_is": "The frozen specification of release 0.1.0 (see tools/freeze_specification_snapshot.py). Never edit by hand.",
    "labels_by_name": {entry["name"]: entry["label_text"] for entry in labels},
    "error_code_names": [entry["code"] for entry in error_codes],
    "protocol_conventions_leaves_by_path": flatten_json_leaves_by_path(_read_json(specification_directory, "protocol_conventions.json")),
    "recipes_formats_leaves_by_path": flatten_json_leaves_by_path_skipping_prose_keys_at_any_depth(
      _read_json(specification_directory, "recipes_circuits_and_presentation_formats.json")),
    "immutable_file_sha256_by_name": {
      name: hashlib.sha256((specification_directory / name).read_bytes()).hexdigest() for name in IMMUTABLE_FILE_NAMES}}


def list_problems_comparing_frozen_snapshot_to_specification_directory(snapshot: Dict[str, Any], specification_directory: Path = SPECIFICATION_DIRECTORY) -> List[str]:
  """Every difference that is NOT a permitted addition."""
  current = build_snapshot_from_specification_directory(specification_directory)
  problems: List[str] = []
  for name, text in snapshot["labels_by_name"].items():
    if name not in current["labels_by_name"]:
      problems.append(f"label {name!r} was removed")
    elif current["labels_by_name"][name] != text:
      problems.append(f"label {name!r} changed its text from {text!r} to {current['labels_by_name'][name]!r}")
  for code in snapshot["error_code_names"]:
    if code not in current["error_code_names"]:
      problems.append(f"error code {code!r} was removed")
  for path, value in snapshot["protocol_conventions_leaves_by_path"].items():
    if path not in current["protocol_conventions_leaves_by_path"]:
      problems.append(f"protocol convention {path} was removed")
    elif current["protocol_conventions_leaves_by_path"][path] != value:
      problems.append(f"protocol convention {path} changed from {value!r} to {current['protocol_conventions_leaves_by_path'][path]!r}")
  # A snapshot written before Phase 2 has no recipes section: nothing was frozen there yet, so there is nothing to compare (the next deliberate --write freezes it).
  for path, value in snapshot.get("recipes_formats_leaves_by_path", {}).items():
    if path not in current["recipes_formats_leaves_by_path"]:
      problems.append(f"recipes and formats specification {path} was removed")
    elif current["recipes_formats_leaves_by_path"][path] != value:
      problems.append(f"recipes and formats specification {path} changed from {value!r} to {current['recipes_formats_leaves_by_path'][path]!r}")
  for name, digest in snapshot["immutable_file_sha256_by_name"].items():
    if current["immutable_file_sha256_by_name"].get(name) != digest:
      problems.append(f"immutable file {name} changed (sha256 {digest} became {current['immutable_file_sha256_by_name'].get(name)})")
  return problems


def load_frozen_snapshot() -> Dict[str, Any]:
  return json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))


def main(argument_list: Optional[List[str]] = None) -> int:
  parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
  mode = parser.add_mutually_exclusive_group(required=True)
  mode.add_argument("--write", action="store_true", help="rewrite the frozen snapshot from the current spec/ (a deliberate act)")
  mode.add_argument("--check", action="store_true", help="report problems with the current spec/ against the frozen snapshot")
  arguments = parser.parse_args(argument_list)
  if arguments.write:
    SNAPSHOT_PATH.parent.mkdir(parents=True, exist_ok=True)
    SNAPSHOT_PATH.write_text(json.dumps(build_snapshot_from_specification_directory(), indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {SNAPSHOT_PATH}")
    return 0
  problems = list_problems_comparing_frozen_snapshot_to_specification_directory(load_frozen_snapshot())
  for problem in problems:
    print("PROBLEM:", problem)
  print(f"{len(problems)} problem(s)")
  return 1 if problems else 0


if __name__ == "__main__":
  sys.exit(main())
