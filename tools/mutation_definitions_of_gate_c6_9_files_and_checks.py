"""What the planted defects of gate C6.9 have in common: the files that are mutated, the eight checks of the gate, and the form of one definition.

Part of the meta-test of gate C6.9 (tools/mutation_checks_of_the_phase_6_gates.py, entries c6_9_*; the definitions are in the three modules
mutation_definitions_of_gate_c6_9_python_adapters.py, mutation_definitions_of_gate_c6_9_javascript_adapters.py and
mutation_definitions_of_gate_c6_9_oracles_and_record_checks_of_the_gate.py). Nothing here runs anything.
"""
from __future__ import annotations

from pathlib import Path
from typing import Tuple

# (name, the real defect it stands for, the file relative to the project root, the old text that appears EXACTLY ONCE in that file, the new text, the check of the gate in which the gate must fail FIRST)
MutationDefinitionOfAFileAndTheCheckThatMustFail = Tuple[str, str, str, str, str, int]

PROJECT_ROOT_OF_THE_DEFINITIONS_OF_GATE_C6_9 = Path(__file__).resolve().parent.parent

PYTHON_DEVICE_FACING_ADAPTER_FILE = "python/airs_zero_knowledge_privacy_recipes/agent/one_id_identity_message_signers.py"
PYTHON_LIBRARY_FACING_ADAPTER_FILE = "python/airs_zero_knowledge_privacy_recipes/agent/level_b_signers_that_use_the_one_id_identity_signer.py"
JAVASCRIPT_DEVICE_FACING_ADAPTER_FILE = "javascript/src/agent/one_id_identity_message_signers.mjs"
JAVASCRIPT_LIBRARY_FACING_ADAPTER_FILE = "javascript/src/agent/level_b_signers_that_use_the_one_id_identity_signer.mjs"
PYTHON_PACKAGE_EXPORT_TABLE_FILE = "python/airs_zero_knowledge_privacy_recipes/__init__.py"
JAVASCRIPT_PACKAGE_EXPORT_LIST_FILE = "javascript/src/index.mjs"
DRIVER_FOR_THE_MACHINE_THAT_HOLDS_THE_KEY_FILE = "tools/hardware_signers_for_level_b/sign_a_level_b_challenge_with_the_one_id_identity_signer_on_this_machine.py"


def find_the_relative_path_of_the_file_of_gate_c6_9() -> str:
  matches = sorted(path.name for path in (PROJECT_ROOT_OF_THE_DEFINITIONS_OF_GATE_C6_9 / "gates").glob("gate_c6_9_*.py"))
  if len(matches) != 1:
    raise SystemExit(f"expected exactly one gate file that starts with gate_c6_9_, found {matches}")
  return "gates/" + matches[0]


FILE_OF_GATE_C6_9 = find_the_relative_path_of_the_file_of_gate_c6_9()

# The eight checks of gate C6.9, in the order in which the gate runs them (a run against a mutated copy stops at the first check that fails):
CHECK_OF_C6_9_THE_STRUCTURE_OF_THE_ADAPTER_FILES = 1
CHECK_OF_C6_9_THE_KEY_READER_AND_THE_DIGEST_SIGNER_IN_BOTH_LANGUAGES = 2
CHECK_OF_C6_9_THE_ROUTE_THROUGH_THE_ONE_ID_PYTHON_SDK = 3
CHECK_OF_C6_9_THE_ROUTE_THROUGH_THE_HELPER_PROGRAM_IN_BOTH_LANGUAGES = 4
CHECK_OF_C6_9_THE_REAL_PRESENTATIONS_MADE_THROUGH_THE_ADAPTERS = 5
CHECK_OF_C6_9_THE_RECORD_OF_THE_REAL_TPM_SIGNATURE = 6
CHECK_OF_C6_9_THE_LEAK_SCAN_OF_EVERY_ERROR_TEXT = 7
CHECK_OF_C6_9_THE_NEGATIVE_CONTROLS_OF_THE_FORMULAS_THE_MACHINERY_AND_THE_RECORD = 8
NUMBER_OF_CHECKS_OF_GATE_C6_9 = 8
