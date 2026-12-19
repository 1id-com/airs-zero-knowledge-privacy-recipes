"""Build step of the Python distribution (gate C8.3; the metadata is in pyproject.toml).

The library looks for its data files in four directories INSIDE the installed package (see recipe_modules_locator.py, specification_files_locator.py and
recipe_definitions_and_circuit_parameter_files.py): _recipes/, specification_files/, _parameters/ and (for the test vectors) _vectors/. In the repository these
files live in recipes/, spec/, parameters/ and vectors/, outside python/, so this command copies them into the built package, filtered so that the wheel
never holds a proving key (*.zkey), a witness calculator (*.wasm), a circuit source or the JavaScript side of a recipe.

Nothing else happens here: no network, no subprocess.
"""
from __future__ import annotations

import fnmatch
import shutil
from pathlib import Path
from typing import Iterable, List, Tuple

from setuptools import setup
from setuptools.command.build_py import build_py

PROJECT_ROOT_DIRECTORY = Path(__file__).resolve().parent
PACKAGE_DIRECTORY_NAME = "airs_zero_knowledge_privacy_recipes"

# (source directory under the project root, directory name inside the package, file patterns kept; each pattern is matched against the path relative to the source directory)
TREES_COPIED_INTO_THE_PACKAGE_WITH_THE_PATTERNS_OF_THE_FILES_KEPT: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
  ("recipes", "_recipes", ("*/python/*.py", "*/README.md", "*/LINKED_LIBRARIES.json")),
  ("parameters", "_parameters", ("*/verification_key.json", "*/parameter_files_record.json", "*/PROVENANCE.md")),
  ("spec", "specification_files", ("*.json",)),
  ("vectors", "_vectors", ("*.json", "README.md")),
)


def list_files_of_a_tree_that_match_any_of_the_patterns(source_tree: Path, patterns: Iterable[str]) -> List[Path]:
  matching_relative_paths: List[Path] = []
  for candidate in sorted(source_tree.rglob("*")):
    if not candidate.is_file() or "__pycache__" in candidate.parts:
      continue
    relative_path_text = candidate.relative_to(source_tree).as_posix()
    if any(fnmatch.fnmatchcase(relative_path_text, pattern) for pattern in patterns):
      matching_relative_paths.append(Path(relative_path_text))
  return matching_relative_paths


class BuildPyCommandThatCopiesRecipesParametersSpecificationAndVectorsIntoThePackage(build_py):
  def run(self) -> None:
    super().run()
    package_build_directory = Path(self.build_lib) / PACKAGE_DIRECTORY_NAME
    for source_directory_name, directory_name_inside_package, patterns in TREES_COPIED_INTO_THE_PACKAGE_WITH_THE_PATTERNS_OF_THE_FILES_KEPT:
      source_tree = PROJECT_ROOT_DIRECTORY / source_directory_name
      if not source_tree.is_dir():
        raise SystemExit("setup.py: the source directory " + str(source_tree) + " is missing; build from a clean export of the release files")
      files_to_copy = list_files_of_a_tree_that_match_any_of_the_patterns(source_tree, patterns)
      if not files_to_copy:
        raise SystemExit("setup.py: no file of " + str(source_tree) + " matches " + repr(patterns) + "; nothing would be packaged")
      for relative_path in files_to_copy:
        destination_path = package_build_directory / directory_name_inside_package / relative_path
        destination_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_tree / relative_path, destination_path)


setup(cmdclass={"build_py": BuildPyCommandThatCopiesRecipesParametersSpecificationAndVectorsIntoThePackage})
