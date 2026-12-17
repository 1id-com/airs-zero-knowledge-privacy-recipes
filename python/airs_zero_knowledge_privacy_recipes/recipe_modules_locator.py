"""Finds and loads the recipe modules. Each recipe's prover and verifier code lives in its own directory under recipes/ (contract RC-02), whose
names contain hyphens and so cannot be imported as packages; this module loads them by file path and caches them."""
from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from types import ModuleType
from typing import List

ENVIRONMENT_VARIABLE_THAT_OVERRIDES_THE_RECIPES_DIRECTORY = "AIRS_ZKPR_RECIPES_DIRECTORY"


def list_candidate_recipes_directories_in_priority_order() -> List[Path]:
  this_file = Path(__file__).resolve()
  candidates = []
  override = os.environ.get(ENVIRONMENT_VARIABLE_THAT_OVERRIDES_THE_RECIPES_DIRECTORY)
  if override:
    candidates.append(Path(override))
  candidates.append(this_file.parent / "_recipes")        # installed package: recipes shipped as package data
  candidates.append(this_file.parents[2] / "recipes")     # development tree and the repository: repository root recipes/
  return candidates


def find_recipes_directory() -> Path:
  for candidate in list_candidate_recipes_directories_in_priority_order():
    if candidate.is_dir():
      return candidate
  raise FileNotFoundError("recipes directory not found; looked in: " + ", ".join(str(candidate) for candidate in list_candidate_recipes_directories_in_priority_order()))


def load_recipe_module(recipe_directory_name: str, module_file_stem: str) -> ModuleType:
  qualified_module_name = f"airs_zero_knowledge_privacy_recipes._recipe_modules.{recipe_directory_name.replace('-', '_')}.{module_file_stem}"
  if qualified_module_name in sys.modules:
    return sys.modules[qualified_module_name]
  module_path = find_recipes_directory() / recipe_directory_name / "python" / f"{module_file_stem}.py"
  if not module_path.is_file():
    raise FileNotFoundError(f"recipe module not found: {module_path}")
  specification = importlib.util.spec_from_file_location(qualified_module_name, module_path)
  module = importlib.util.module_from_spec(specification)
  sys.modules[qualified_module_name] = module
  try:
    specification.loader.exec_module(module)
  except BaseException:
    del sys.modules[qualified_module_name]
    raise
  return module
