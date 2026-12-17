"""Which circuit and which bundled parameter files each recipe uses (spec/recipes_circuits_and_presentation_formats.json), and where those files are.

Parameter files live in `parameters/<parameters_directory>/` of the repository (development tree), in `_parameters/` of the installed package, or in the directory named
by the environment variable AIRS_ZKPR_PARAMETERS_DIRECTORY (which wins). They are: `<circuit_name>.wasm`, `<circuit_name>.zkey`, `verification_key.json`
(see tools/build_circuit_parameters.py and the PROVENANCE.md next to them).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Tuple

from .specification_files_locator import load_specification_json_file

ENVIRONMENT_VARIABLE_THAT_OVERRIDES_THE_PARAMETERS_DIRECTORY = "AIRS_ZKPR_PARAMETERS_DIRECTORY"

_FORMATS_SPECIFICATION = load_specification_json_file("recipes_circuits_and_presentation_formats.json")
PRESENTATION_FORMAT_TEXT: str = _FORMATS_SPECIFICATION["presentation_format_text"]
ALLOWED_CLOCK_SKEW_IN_SECONDS: int = int(_FORMATS_SPECIFICATION["allowed_clock_skew_in_seconds"])
BN254_BASE_FIELD_PRIME_Q: int = int(_FORMATS_SPECIFICATION["snarkjs_groth16_proof_shape"]["base_field_prime_q"])
MAXIMUM_PROOF_TEXT_LENGTH_IN_CHARACTERS: int = int(_FORMATS_SPECIFICATION["snarkjs_groth16_proof_shape"]["maximum_proof_text_length_in_characters"])


class RecipeDefinition(NamedTuple):
  recipe_name: str
  recipe_number: int
  directory_name: str
  circuit_name: str
  parameters_directory_name: str
  tree_depth: int
  public_signal_order: Tuple[str, ...]
  presentation_member_names: Tuple[str, ...]
  # Recipe R8 only (phase 4): the depth of the marks tree of this recipe's circuit (2^marks_tree_depth marks). 0 for every recipe that has no marks list; a default, so that
  # nothing that builds a RecipeDefinition for R1 to R4 changes.
  marks_tree_depth: int = 0
  # The two Level B recipes only (phase 6): "p256" or "rsa_2048", the key type of the hardware key that their circuit checks a signature of. "" for every other recipe; a default, so
  # that nothing that builds a RecipeDefinition for the other recipes changes.
  level_b_hardware_key_type: str = ""


def get_recipe_definition(recipe_name: str) -> RecipeDefinition:
  if recipe_name not in _FORMATS_SPECIFICATION["recipes"]:
    raise KeyError(f"unknown recipe name: {recipe_name!r}")
  entry = _FORMATS_SPECIFICATION["recipes"][recipe_name]
  return RecipeDefinition(
    recipe_name, int(entry["recipe_number"]), entry["directory"], entry["circuit_name"], entry["parameters_directory"], int(entry["tree_depth"]),
    tuple(entry["public_signal_order"]), tuple(entry["presentation_members"]), int(entry.get("marks_tree_depth", 0)), str(entry.get("level_b_hardware_key_type", "")))


def list_candidate_parameters_root_directories_in_priority_order() -> List[Path]:
  this_file = Path(__file__).resolve()
  candidates = []
  override = os.environ.get(ENVIRONMENT_VARIABLE_THAT_OVERRIDES_THE_PARAMETERS_DIRECTORY)
  if override:
    candidates.append(Path(override))
  candidates.append(this_file.parents[1] / "_parameters")  # installed package: parameters shipped as package data
  candidates.append(this_file.parents[3] / "parameters")   # development tree and the repository: <root>/parameters
  return candidates


def find_parameters_directory(parameters_directory_name: str) -> Path:
  for root in list_candidate_parameters_root_directories_in_priority_order():
    candidate = root / parameters_directory_name
    if candidate.is_dir():
      return candidate
  raise FileNotFoundError("parameter files not found for " + parameters_directory_name + "; looked under: "
                          + ", ".join(str(root) for root in list_candidate_parameters_root_directories_in_priority_order()))


def load_bundled_verification_key(recipe_definition: RecipeDefinition) -> Dict[str, Any]:
  return json.loads((find_parameters_directory(recipe_definition.parameters_directory_name) / "verification_key.json").read_text(encoding="utf-8"))


def locate_proving_artifact_paths(recipe_definition: RecipeDefinition) -> Tuple[str, str]:
  """Returns (wasm path, zkey path) of the recipe's circuit; raises FileNotFoundError naming the missing file (the proving key is not shipped with every package)."""
  directory = find_parameters_directory(recipe_definition.parameters_directory_name)
  wasm_path = directory / f"{recipe_definition.circuit_name}.wasm"
  zkey_path = directory / f"{recipe_definition.circuit_name}.zkey"
  for path in (wasm_path, zkey_path):
    if not path.is_file():
      raise FileNotFoundError(f"parameter file not found: {path}")
  return str(wasm_path), str(zkey_path)
