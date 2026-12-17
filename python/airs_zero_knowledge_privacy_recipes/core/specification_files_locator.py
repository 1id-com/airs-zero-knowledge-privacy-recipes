"""Finds the language-neutral specification files (spec/) both for a development tree and for an installed package."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, List

ENVIRONMENT_VARIABLE_THAT_OVERRIDES_THE_SPECIFICATION_DIRECTORY = "AIRS_ZKPR_SPECIFICATION_DIRECTORY"


def list_candidate_specification_directories_in_priority_order() -> List[Path]:
  this_file = Path(__file__).resolve()
  candidates = []
  override = os.environ.get(ENVIRONMENT_VARIABLE_THAT_OVERRIDES_THE_SPECIFICATION_DIRECTORY)
  if override:
    candidates.append(Path(override))
  candidates.append(this_file.parents[1] / "specification_files")        # installed package: files shipped as package data
  candidates.append(this_file.parents[3] / "spec")                       # development tree: repository root spec/
  return candidates


def find_specification_directory() -> Path:
  for candidate in list_candidate_specification_directories_in_priority_order():
    if (candidate / "poseidon_bn254_parameters.json").is_file():
      return candidate
  raise FileNotFoundError(
    "specification directory not found; looked in: "
    + ", ".join(str(candidate) for candidate in list_candidate_specification_directories_in_priority_order()))


def load_specification_json_file(file_name: str) -> Any:
  with open(find_specification_directory() / file_name, "r", encoding="utf-8") as specification_file:
    return json.load(specification_file)


def read_specification_file_octets(file_name: str) -> bytes:
  """The exact octets of a specification file (the JavaScript module has the same function); used to fingerprint the files that were read."""
  return (find_specification_directory() / file_name).read_bytes()
