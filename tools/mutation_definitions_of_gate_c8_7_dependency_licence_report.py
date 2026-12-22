"""The planted defects of gate C8.7 (the dependency licence report; DECISIONS F64): plain data, used by tools/mutation_checks_of_the_phase_8_gates.py.

Each definition is (name, what real defect it stands for, file relative to the project root, the exact old text that appears once in that file, the new text, the set of checks of gate C8.7 in which the gate
must FAIL FIRST). The checks of the gate are: 1 every package, its category and its use; 2 the copyleft and the unknown, and what this repository does with them; 3 the contract sentence is not claimed and the
licences of this repository are consistent; 4 the report is made again byte for byte and the two files agree; 5 the tool on damaged inputs and the typed classification cases; 6 negative controls.

TWO ENTRIES (see tools/mutation_checks_of_the_phase_8_gates.py):
  c8_7_tool          the defects planted in tools/write_the_dependency_licence_report.py (all six checks run against each copy; checks 1 to 3 judge the report that the planted tool writes NOW, with the oracles of
                     the gate, and check 4 says that the committed files equal what the tool writes)
  c8_7_gate_oracles  the defects planted in the gate's own side: its typed tables, its own scans and its own comparisons (a wrong oracle must disagree with the real tool, so the gate must fail: this shows
                     that each typed fact is live and not dead text)

HOW THE EXPECTED CHECK WAS CHOSEN. A defect that changes a category, a use or a list is judged by the independent oracles of checks 1 to 3. A defect that changes only a reason text, the order of keys, or a
hash that the oracles do not read is found by the byte comparison of check 4 (and is named so below: the oracles compare categories, not reason texts). A defect of what the tool does with a DAMAGED input
(a licence of an unknown kind, an alternative, an AND, a mixed expression, a typed statement that is no longer true, two licences that disagree, `--check`) cannot be seen on the real inputs: it is found by check 5.
The first run of each entry showed whether the gate agrees; a defect found by an EARLIER check than expected, or by none, was examined and never relabelled blindly (notes in DECISIONS F64).
"""
from __future__ import annotations

from pathlib import Path
from typing import List, Tuple

TOOL_FILE = "tools/write_the_dependency_licence_report.py"
NUMBER_OF_CHECKS_RUN_AGAINST_EVERY_COPY = 6


def find_the_gate_file_relative_to_the_project_root() -> str:
  matches = sorted(path.name for path in (Path(__file__).resolve().parent.parent / "gates").glob("gate_c8_7_*.py"))
  if len(matches) != 1:
    raise SystemExit(f"expected exactly one gate file that starts with gate_c8_7_, found {matches}")
  return "gates/" + matches[0]


GATE_FILE = find_the_gate_file_relative_to_the_project_root()


# ============================================================================================================================================ the defects of the tool

DEFINITIONS_OF_THE_TOOL: List[Tuple] = [
  # ---- the classification of a declared licence text
  ("tool_treats_the_gpl_3_0_token_as_a_permissive_licence", "the classification table lets a copyleft licence through as permissive",
   TOOL_FILE, '"Python-2.0", "PSF-2.0", "Zlib"})', '"Python-2.0", "PSF-2.0", "Zlib", "GPL-3.0"})', {1}),
  ("tool_does_not_know_the_prefix_of_the_gpl_family", "a copyleft token is not recognised as copyleft (it becomes `unrecognised`)",
   TOOL_FILE, 'PREFIXES_OF_LICENCE_TOKENS_THAT_ARE_COPYLEFT = ("GPL", "AGPL",', 'PREFIXES_OF_LICENCE_TOKENS_THAT_ARE_COPYLEFT = ("XGPL", "AGPL",', {1}),
  ("tool_does_not_treat_the_text_UNKNOWN_as_nothing_declared", "a package that declares UNKNOWN is judged as if it had declared a licence that this report does not recognise: the category stays, the reason text changes (found by the byte comparison, because the oracles compare categories)",
   TOOL_FILE, 'DECLARED_TEXTS_THAT_MEAN_NO_LICENCE_WAS_DECLARED = frozenset({"", "UNKNOWN", "NONE"})', 'DECLARED_TEXTS_THAT_MEAN_NO_LICENCE_WAS_DECLARED = frozenset({"", "NONE"})', {4}),
  ("tool_never_takes_the_permissive_alternative_of_an_or_expression", "an OR expression with a permissive alternative is no longer recognised as such (the reason text changes on the real data; the category of 'MIT OR GPL-3.0' would be wrong)",
   TOOL_FILE, 'elif joined_by == "OR" and "permissive" in kinds_of_the_tokens:', 'elif joined_by == "OR" and "permissive" in kinds_of_the_tokens and False:', {4}),
  ("tool_calls_an_and_expression_with_a_copyleft_token_permissive", "GPL-3.0 AND MIT is reported as permissive",
   TOOL_FILE, '  elif "copyleft" in kinds_of_the_tokens:\n', '  elif "copyleft" in kinds_of_the_tokens and joined_by != "AND":\n', {5}),
  ("tool_accepts_an_expression_that_mixes_or_and_and", "(MIT AND ISC) OR GPL-3.0 is classified instead of being listed as not recognised",
   TOOL_FILE, 'if "unrecognised" in kinds_of_the_tokens or joined_by == "mixed":', 'if "unrecognised" in kinds_of_the_tokens:', {5}),
  ("tool_calls_every_licence_classifier_that_names_a_copyleft_licence_unrecognised_only", "a PyPI classifier of the GNU family is listed as unknown instead of copyleft",
   TOOL_FILE, '"category": "copyleft" if names_a_copyleft_licence else "unknown_or_unrecognised",', '"category": "unknown_or_unrecognised",', {5}),
  ("tool_leaves_the_copyleft_by_a_choice_of_alternatives_out_of_the_copyleft_list", "a package that offers a copyleft alternative is not listed with the copyleft packages",
   TOOL_FILE, 'if entry["licence"]["category"] in ("copyleft", "permissive_by_a_choice_of_alternatives")]', 'if entry["licence"]["category"] == "copyleft"]', {5}),
  # ---- the use of each package
  ("tool_walks_from_the_development_dependencies_of_npm_too", "every development package is reported as a run-time package of npm",
   TOOL_FILE, '  for dependency_name in sorted(packages[""].get("dependencies", {})):\n',
   '  for dependency_name in sorted(list(packages[""].get("dependencies", {})) + list(packages[""].get("devDependencies", {}))):\n', {1}),
  ("tool_does_not_follow_the_dependencies_of_a_runtime_package", "only the direct dependencies of package.json are reported as run-time packages (snarkjs's own dependencies are not)",
   TOOL_FILE, '      if resolved_path is not None:\n        pending.append(resolved_path)\n  return reached\n', '      pass\n  return reached\n', {1}),
  ("tool_resolves_every_npm_dependency_at_the_top_level_only", "npm's resolution (the nearest node_modules above the requiring package) is replaced by the top level; the nested copies are not found",
   TOOL_FILE, '    candidate = (current_path + "/" if current_path else "") + "node_modules/" + dependency_name\n', '    candidate = "node_modules/" + dependency_name\n', {1}),
  ("tool_takes_the_optional_extras_as_run_time_requirements", "the packages of the optional extras (anoncreds, oneid) are reported as run-time packages of the Python package",
   TOOL_FILE, '  runtime_names = collect_the_names_reached_from_these_starting_names(runtime_requirement_names, edges)\n',
   '  runtime_names = collect_the_names_reached_from_these_starting_names(runtime_requirement_names + [name for names in extra_requirement_names.values() for name in names], edges)\n', {1}),
  ("tool_reports_the_python_runtime_packages_as_development_only", "a Python run-time package is reported as development and build only",
   TOOL_FILE, '  if name in runtime_names:\n    return "runtime of the Python package"\n', '  if False:\n    return "runtime of the Python package"\n', {1}),
  ("tool_takes_no_use_for_python_3_9_from_python_3_12", "the environment of Python 3.9 gets one use for every package instead of the use by name from Python 3.12",
   TOOL_FILE, 'use = use_by_name_of_the_python_312_environment[canonical_name] + " (by name, from the environment of Python 3.12)"', 'use = "development and build only"', {1}),
  ("tool_walks_the_installed_requirements_without_their_environment_markers", "a requirement that an installed distribution declares only for an extra, or only for another platform, is followed as a run-time requirement",
   TOOL_FILE, '      if requirement.marker is not None and not requirement.marker.evaluate({"extra": ""}):\n', '      if False:\n', {1}),
  ("tool_lists_the_npm_dependents_of_the_root_package_too", "the packages that are required by the repository's own package.json are said to be installed because of the repository itself",
   TOOL_FILE, '    if path == "":\n      continue\n    requiring_name = entry.get("name") or path.rsplit("node_modules/", 1)[1]', '    if False:\n      continue\n    requiring_name = entry.get("name") or path.rsplit("node_modules/", 1)[1]', {4}),
  # ---- what the repository does with the packages, and the lists
  ("tool_leaves_the_environment_of_python_3_9_out_of_the_lists", "the copyleft and unknown lists do not look at the environment of Python 3.9 (the entry of anoncreds that belongs to the environment of Python 3.9 is missing from the unknown list; until DECISIONS F78 the entry of setuptools 53.0.0 was missing too)",
   TOOL_FILE, ' + [("python3_9", entry) for entry in python_environments["python3_9"]["packages"]]\n', '\n', {2}),
  ("tool_does_not_look_for_the_library_files_that_import_a_package", "the statement about snarkjs says that no library file imports it",
   TOOL_FILE, '      library_files_that_import_it = list_the_library_files_that_import_a_javascript_package(package["name"])\n', '      library_files_that_import_it = []\n', {2}),
  ("tool_does_not_see_a_dynamic_import_of_a_package", "the scan for imports misses `import(\"snarkjs\")`",
   TOOL_FILE, "r'import\\s*\\(\\s*[\"\\']' + re.escape(package_name) + r'[\"\\']\\s*\\)',", "r'importx\\s*\\(\\s*[\"\\']' + re.escape(package_name) + r'[\"\\']\\s*\\)',", {2}),
  ("tool_does_not_check_the_evidence_of_a_typed_statement", "a typed statement about a package is reported although the file no longer holds the text that is its evidence",
   TOOL_FILE, '      if text_that_must_appear not in read_text_file_of_the_repository(relative_path):\n', '      if False:\n', {5}),
  ("tool_does_not_check_the_statement_of_a_data_file", "a data file is reported as taken from circomlibjs although the statement is no longer in the file that holds it",
   TOOL_FILE, '    if statement["text_that_the_file_holds"] not in read_text_file_of_the_repository(statement["statement_found_in"]):\n', '    if False:\n', {5}),
  ("tool_lists_only_the_first_data_file_that_holds_values_of_a_copyleft_package", "the second data file (the Baby Jubjub constants) is left out of the report",
   TOOL_FILE, '  for statement in TYPED_STATEMENTS_ABOUT_DATA_FILES_THAT_HOLD_VALUES_TAKEN_FROM_AN_NPM_PACKAGE:\n    entries_of_the_package_in_the_lock',
   '  for statement in TYPED_STATEMENTS_ABOUT_DATA_FILES_THAT_HOLD_VALUES_TAKEN_FROM_AN_NPM_PACKAGE[:1]:\n    entries_of_the_package_in_the_lock', {2}),
  ("tool_states_the_category_in_place_of_the_licence_of_the_package_of_a_data_file", "the data-file table says `copyleft` where it must say the licence text GPL-3.0",
   TOOL_FILE, '"licence_that_the_package_declares": entries_of_the_package_in_the_lock[0]["licence"]["declared_text"],', '"licence_that_the_package_declares": entries_of_the_package_in_the_lock[0]["licence"]["category"],', {2}),
  ("tool_does_not_list_the_circomlib_includes_of_the_circuit_sources", "the circuits that include circomlib templates are not listed",
   TOOL_FILE, '      if lines:\n', '      if False:\n', {2}),
  ("tool_counts_the_files_that_were_not_changed_by_this_project", "the vendored circuits are said to have 7 changed files where 3 were changed",
   TOOL_FILE, 'if facts["changed_by_this_project"]),', 'if not facts["changed_by_this_project"]),', {2}),
  ("tool_states_the_licence_file_name_as_the_licence_of_a_vendored_circuit", "a vendored circuit is reported with a file name where its licence name must be",
   TOOL_FILE, '"licence_name_as_stated_by_the_repository": source["licence_name_as_stated_by_the_repository"], "licence_file_in_this_repository"',
   '"licence_name_as_stated_by_the_repository": source["licence_file_in_this_repository"], "licence_file_in_this_repository"', {2}),
  ("tool_states_the_url_as_the_licence_of_a_nested_repository", "the nested circom-pairing repository is not reported with its GPL-3.0 licence",
   TOOL_FILE, '"licence_name_as_stated_by_the_repository": nested["licence_name_as_stated_by_the_repository"]} for nested in source["nested_repositories"]]})',
   '"licence_name_as_stated_by_the_repository": nested["upstream_repository_url"]} for nested in source["nested_repositories"]]})', {2}),
  ("tool_does_not_list_the_circomlib_templates_that_a_vendored_circuit_includes", "the vendored circuits are said to include no circomlib templates",
   TOOL_FILE, '"circomlib_templates_that_the_vendored_sources_include": sorted(source["circomlib_includes_resolved_through_the_library_path"]),', '"circomlib_templates_that_the_vendored_sources_include": [],', {2}),
  ("tool_states_the_name_of_the_library_as_its_version", "a linked library is reported with its name where its version must be",
   TOOL_FILE, '"recipe_directory": document["recipe_directory"], "distribution_name": library["distribution_name"], "version": library["version"],',
   '"recipe_directory": document["recipe_directory"], "distribution_name": library["distribution_name"], "version": library["distribution_name"],', {2}),
  ("tool_does_not_list_a_linked_library_with_an_unrecognised_licence_as_unknown", "a linked library that states a licence that nobody has judged is not listed with the unknown licences",
   TOOL_FILE, '    if library["licence"]["category"] == "unknown_or_unrecognised":\n', '    if False:\n', {5}),
  ("tool_lists_every_recipe_directory_as_one_without_a_linked_libraries_file", "the recipe directories without a LINKED_LIBRARIES.json are all of them",
   TOOL_FILE, 'if path.is_dir() and not (path / "LINKED_LIBRARIES.json").is_file())', 'if path.is_dir())', {2}),
  # ---- what the report says about the contract sentence and the licence of this repository
  ("tool_says_that_the_contract_sentence_of_rc_18_is_met", "the report claims the contract sentence of RC-18",
   TOOL_FILE, '"rc_18_status": "NOT MET as the contract sentence states it",', '"rc_18_status": "MET",', {3}),
  ("tool_calls_every_licence_compatible_and_drops_the_legal_advice_note", "the report states a legal conclusion that it must not state",
   TOOL_FILE, '"It chooses no licence, makes no statement about whether any combination of licences may be used together, and is not legal advice. The licence is the human\'s decision (D-3, F-Q4)."',
   '"It finds every licence compatible. The licence is the human\'s decision (D-3, F-Q4)."', {3}),
  ("tool_leaves_the_third_option_of_section_5_out", "the options of section 5 of the contract are quoted with one missing",
   TOOL_FILE, '    "(c) choose another toolchain.",\n', '', {3}),
  ("tool_says_that_no_license_file_is_present_whatever_the_root_holds", "the report says that no LICENSE file exists when the root holds one",
   TOOL_FILE, '"a_license_file_is_present": (PROJECT_ROOT / "LICENSE").exists(),', '"a_license_file_is_present": False,', {3}),
  ("tool_does_not_compare_the_licence_of_pyproject_with_the_licence_of_package_json", "the two package files state different licences and the report states one",
   TOOL_FILE, '  if licence_match_in_pyproject is None or licence_match_in_pyproject.group(1) != package_json["license"]:\n', '  if False:\n', {5}),
  ("tool_does_not_notice_a_readme_that_uses_an_icon", "an icon is used and the Lucide notice is not said to be needed",
   TOOL_FILE, 'if re.search(r"<svg|lucide", text, re.I)]', 'if re.search(r"<svgx|lucidex", text, re.I)]', {5}),
  ("tool_does_not_see_a_licence_header_line_of_a_file_of_the_repository", "a file of the repository's own code that carries another licence identifier is not listed",
   TOOL_FILE, 'SPDX-License-Identifier:\\s*\\S+", re.M)', 'SPDX-License-Identifierx:\\s*\\S+", re.M)', {5}),
  # ---- the hashes, the order of the keys, the run-time errors and the options
  ("tool_hashes_another_file_as_the_lock_file", "the report names a SHA-256 of the lock file that is not the lock file's",
   TOOL_FILE, 'lock_text_sha256 = sha256_hexadecimal_of_a_file_of_the_repository("DEPENDENCIES.lock.json")', 'lock_text_sha256 = sha256_hexadecimal_of_a_file_of_the_repository("package.json")', {4}),
  ("tool_does_not_hash_package_lock_json_as_an_input", "an input file of the report is not hashed into it",
   TOOL_FILE, '"DEPENDENCIES.lock.json", "package.json", "package-lock.json", "pyproject.toml", "requirements-dev.txt", "circuits/third_party/MANIFEST.json")',
   '"DEPENDENCIES.lock.json", "package.json", "pyproject.toml", "requirements-dev.txt", "circuits/third_party/MANIFEST.json")', {4}),
  ("tool_does_not_hash_the_linked_libraries_files", "the files that state the licences of the linked libraries are not among the hashed inputs",
   TOOL_FILE, '+ [path.relative_to(PROJECT_ROOT).as_posix() for path in sorted(PROJECT_ROOT.glob(LINKED_LIBRARIES_PATHS_GLOB))]},', '},', {4}),
  ("tool_writes_the_json_members_in_the_order_of_their_making", "the JSON file does not have sorted keys, so its bytes depend on the order in which the tool made the members",
   TOOL_FILE, 'json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True)', 'json.dumps(report, indent=2, sort_keys=False, ensure_ascii=True)', {4}),
  ("tool_does_not_stop_for_a_runtime_dependency_that_the_lock_lacks", "a run-time dependency of package.json that package-lock.json does not hold is passed over (a None path goes on into the walk)",
   TOOL_FILE, '    if resolved_path is None:\n      raise ValueError(f"package-lock.json has no entry for the runtime dependency {dependency_name}")\n',
   '    if False:\n      raise ValueError(f"package-lock.json has no entry for the runtime dependency {dependency_name}")\n', {5}),
  ("tool_with_check_never_says_that_a_file_differs", "`--check` always exits 0, so a stale committed report is never found",
   TOOL_FILE, '    if differs:\n', '    if False:\n', {5}),
  ("tool_ignores_the_project_root_that_it_is_given", "`--project-root` is read and not used, so the gate's planted inputs are never read (every refusal of check 5 is missed)",
   TOOL_FILE, '    PROJECT_ROOT = Path(arguments.project_root).resolve()\n', '    PROJECT_ROOT = PROJECT_ROOT\n', {5}),
]


# ============================================================================================================================================ the defects of the gate's own side

DEFINITIONS_OF_THE_GATES_OWN_SIDE: List[Tuple] = [
  ("gate_table_says_that_gpl_3_0_is_permissive", "the typed table of declared licence texts is wrong for the most important entry",
   GATE_FILE, '"GPL-3.0": "copyleft", "ISC": "permissive",', '"GPL-3.0": "permissive", "ISC": "permissive",', {1}),
  ("gate_table_has_no_entry_for_the_text_UNKNOWN", "a declared text that nobody has judged is let through",
   GATE_FILE, '"PSF-2.0": "permissive",\n    "UNKNOWN": "unknown_or_unrecognised"}', '"PSF-2.0": "permissive",\n    }', {1}),
  ("gate_typed_set_of_the_npm_run_time_packages_lacks_web_worker", "the typed set of the 24 run-time packages of npm is not the set that npm reports",
   GATE_FILE, '"wasmbuilder", "wasmcurves", "web-worker"})', '"wasmbuilder", "wasmcurves"})', {1}),
  ("gate_oracle_of_npm_does_not_know_the_dev_optional_flag", "the oracle reads the flags of package-lock.json and forgets one of the two flags that mean a development package",
   GATE_FILE, 'if path == "" or entry.get("dev") or entry.get("devOptional"):', 'if path == "" or entry.get("dev"):', {5}),
  ("gate_typed_set_of_the_python_run_time_packages_lacks_toolz", "the typed set of the 14 run-time Python packages is not the set that the METADATA files give",
   GATE_FILE, '"pydantic-core", "toolz", "typing-extensions", "typing-inspection"})', '"pydantic-core", "typing-extensions", "typing-inspection"})', {1}),
  ("gate_typed_extras_lack_the_oneid_extra", "the typed extras of the Python package are not the extras that pyproject.toml has",
   GATE_FILE, 'EXPECTED_PYTHON_NAMES_OF_THE_EXTRAS = {"anoncreds": frozenset({"anoncreds"}), "oneid": frozenset({"oneid"})}', 'EXPECTED_PYTHON_NAMES_OF_THE_EXTRAS = {"anoncreds": frozenset({"anoncreds"})}', {1}),
  ("gate_expects_another_use_text_for_the_npm_run_time_packages", "the typed text of the use of a run-time package of npm differs from the report's",
   GATE_FILE, 'USE_TEXT_OF_THE_NPM_RUN_TIME_PACKAGES = "runtime of the npm package"', 'USE_TEXT_OF_THE_NPM_RUN_TIME_PACKAGES = "runtime of the package"', {1}),
  ("gate_expects_another_use_text_for_an_optional_extra", "the text of the use of an optional extra differs from the report's",
   GATE_FILE, 'expected_use = "optional extra: " + sorted(', 'expected_use = "optional extras: " + sorted(', {1}),
  ("gate_selects_the_copyleft_packages_with_a_pattern_that_misses_gpl_3_0", "the gate's own selection of the copyleft packages is wrong",
   GATE_FILE, '    if re.search(r"GPL|MPL|EPL|CDDL", entry["declared_license"] or ""):\n      selected.add(("npm", entry["name"], entry["version"]))\n',
   '    if re.search(r"LGPL|MPL|EPL|CDDL", entry["declared_license"] or ""):\n      selected.add(("npm", entry["name"], entry["version"]))\n', {2}),
  ("gate_typed_copyleft_npm_packages_lack_wasmcurves_0_3_0", "the typed list of the 14 copyleft npm packages is not the lock file's",
   GATE_FILE, '("wasmcurves", "0.2.2"), ("wasmcurves", "0.3.0")})', '("wasmcurves", "0.2.2")})', {2}),
  ("gate_selects_the_unknown_packages_without_the_text_UNKNOWN", "the gate's own selection of the packages that declare nothing is wrong for Python",
   GATE_FILE, '    unknown_selected |= {(environment_name, entry["name"], entry["version"]) for entry in view.lock["pip"][environment_name]["packages"] if (entry["declared_license"] or "").strip().upper() in ("", "UNKNOWN", "NONE")}',
   '    unknown_selected |= {(environment_name, entry["name"], entry["version"]) for entry in view.lock["pip"][environment_name]["packages"] if (entry["declared_license"] or "").strip().upper() in ("", "NONE")}', {2}),
  ("gate_expects_other_words_in_the_statement_about_snarkjs", "the typed words of the statement about snarkjs are not the report's",
   GATE_FILE, '"words": ("IMPORTED AT RUN TIME", "STARTED AS A CHILD PROGRAM")', '"words": ("IMPORTED AT RUN TIME", "STARTED AS A CHILD PROCESS")', {2}),
  ("gate_expects_other_evidence_for_the_statement_about_snarkjs", "the typed evidence of the statement about snarkjs is not the report's",
   GATE_FILE, '"evidence": (("javascript/src/engines/snarkjs_groth16_engines.mjs", \'import("snarkjs")\'),', '"evidence": (("javascript/src/engines/snarkjs_groth16_engines.mjs", \'import("snarkjs-x")\'),', {2}),
  ("gate_expects_that_no_library_file_imports_snarkjs", "the typed list of the library files that import snarkjs is not what the scan finds",
   GATE_FILE, '"expected_library_files_that_import_it": ["javascript/src/engines/snarkjs_groth16_engines.mjs"],', '"expected_library_files_that_import_it": [],', {2}),
  ("gate_expects_one_spec_file_only_that_says_values_were_taken_from_circomlib", "the typed list of the spec files that name circomlib as the source of their values is short by one",
   GATE_FILE, 'EXPECTED_SPEC_FILES_THAT_SAY_VALUES_WERE_TAKEN_FROM_CIRCOMLIB = ("spec/bn254_scalar_field_and_baby_jubjub_constants.json", "spec/poseidon_bn254_parameters.json")',
   'EXPECTED_SPEC_FILES_THAT_SAY_VALUES_WERE_TAKEN_FROM_CIRCOMLIB = ("spec/bn254_scalar_field_and_baby_jubjub_constants.json",)', {2}),
  ("gate_expects_a_gpl_circuit_to_be_licensed_under_the_mit_licence", "the typed licence of the vendored ECDSA circuit is wrong",
   GATE_FILE, '"circom-ecdsa-p256": {"report_licence_name_starts_with": "GNU General Public License version 3"', '"circom-ecdsa-p256": {"report_licence_name_starts_with": "MIT"', {2}),
  ("gate_has_another_sentence_of_the_contract_row", "the typed sentence of RC-18 is not the contract's",
   GATE_FILE, 'SENTENCE_OF_CONTRACT_ROW_RC_18 = "Licence is GPL-3.0-only and every dependency licence is compatible."', 'SENTENCE_OF_CONTRACT_ROW_RC_18 = "Licence is GPL-3.0-only and every dependency licence is compatible!"', {3}),
  ("gate_expects_the_status_to_start_with_met", "the gate expects the report to claim the sentence",
   GATE_FILE, 'require(report["rc_18_status"].startswith("NOT MET"),', 'require(report["rc_18_status"].startswith("MET"),', {3}),
  ("gate_expects_other_words_in_the_reason_about_the_data_files", "the typed words of the reasons are not the report's",
   GATE_FILE, '("data files", "circomlibjs"), ("licence decision has been made", "GPL-3.0-only", "option (a)")', '("data files", "circomlib-js"), ("licence decision has been made", "GPL-3.0-only", "option (a)")', {3}),
  ("gate_expects_another_licence_of_the_draft", "the licence that the draft states is typed wrongly",
   GATE_FILE, 'LICENCE_THAT_THE_DRAFT_STATES = "GPL-3.0-only"', 'LICENCE_THAT_THE_DRAFT_STATES = "MIT"', {3}),
  ("gate_believes_that_no_license_file_is_present", "the gate's own look at the project root is wrong",
   GATE_FILE, '  a_licence_file_is_present = any(name.upper().startswith(("LICENSE", "LICENCE", "COPYING")) for name in view.names_at_the_project_root)\n', '  a_licence_file_is_present = False\n', {3}),
  ("gate_expects_another_hash_of_the_licence_text", "the typed SHA-256 of the text of the GNU General Public License is not the text's",
   GATE_FILE, 'THAT_THE_FREE_SOFTWARE_FOUNDATION_PUBLISHES = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"', 'THAT_THE_FREE_SOFTWARE_FOUNDATION_PUBLISHES = "0972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"', {3}),
  ("gate_does_not_compare_the_licence_file_with_the_typed_hash", "the gate takes any LICENSE file for the text of the licence (the negative control of check 6 must then fail)",
   GATE_FILE, 'require(view.sha256_of_the_file_named_license_at_the_project_root == SHA256_OF_THE_TEXT_OF_THE_GNU_GENERAL_PUBLIC_LICENSE_VERSION_3_THAT_THE_FREE_SOFTWARE_FOUNDATION_PUBLISHES,',
   'require(True or view.sha256_of_the_file_named_license_at_the_project_root == SHA256_OF_THE_TEXT_OF_THE_GNU_GENERAL_PUBLIC_LICENSE_VERSION_3_THAT_THE_FREE_SOFTWARE_FOUNDATION_PUBLISHES,', {6}),
  ("gate_finds_an_icon_in_every_readme", "the gate's own scan for icons is wrong",
   GATE_FILE, 'icon_readmes = sorted(path for path, text in view.readme_texts.items() if re.search(r"<svg|lucide", text, re.I))', 'icon_readmes = sorted(path for path, text in view.readme_texts.items() if re.search(r"<svg|lucide|the", text, re.I))', {3}),
  ("gate_expects_a_lock_file_that_does_not_hold_the_pins", "the comparison of the lock file with the pins of requirements-dev.txt is reversed",
   GATE_FILE, 'require(versions_in_the_lock.get(name) == version, f"the lock file is out of date: requirements-dev.txt pins', 'require(versions_in_the_lock.get(name) != version, f"the lock file is out of date: requirements-dev.txt pins', {3}),
  ("gate_expects_another_hash_of_the_lock_file", "the gate's own hash is wrong",
   GATE_FILE, 'require(view.report["sha256_hexadecimal_of_the_lock_file"] == view.sha256_of_the_lock_file,', 'require(view.report["sha256_hexadecimal_of_the_lock_file"] != view.sha256_of_the_lock_file,', {4}),
  ("gate_reads_one_row_too_many_of_a_markdown_table", "the reader of the Markdown tables takes the separator row for data",
   GATE_FILE, '  return rows[2:]  # the header row and the separator row are not data\n', '  return rows[1:]  # the header row and the separator row are not data\n', {4}),
  ("gate_expects_the_tool_to_exit_with_status_1_for_files_that_are_what_it_writes", "the expected exit status of --check on the right files is wrong",
   GATE_FILE, '"files that are what the tool writes", view.fresh_json_text, view.fresh_markdown_text, 0, "identical"', '"files that are what the tool writes", view.fresh_json_text, view.fresh_markdown_text, 1, "identical"', {5}),
  ("gate_expects_another_classification_of_a_copyleft_and_mit_expression", "a typed classification case is wrong",
   GATE_FILE, '("GPL-3.0 AND MIT", "copyleft", "AND")', '("GPL-3.0 AND MIT", "permissive", "AND")', {5}),
]
