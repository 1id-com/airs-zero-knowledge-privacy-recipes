"""The planted defects of gate C8.3 in the BUILD TOOL (tools/build_the_two_packages_from_a_clean_export_and_install_each_alone.py), made by OPERATOR; used by tools/mutation_checks_of_the_phase_8_gates.py
(entry c8_3_build_tool).

HOW THEY WERE MADE. The tool is one file of dense decisions (what the export is, what the build environment holds, how each package is installed alone, what a program's report must say), so the list is a scan
with the standard operators of mutation testing, because a scan does not forget a line that a person would not think of: a comparison moved by one step or turned over, `and` and `or` exchanged, a `not`
dropped, a refusal replaced by `pass`, a statement that only updates state replaced by `pass` (the method and the generator: tools/generate_operator_mutations_of_python_recipe_files_for_the_mutation_meta_test.py).
A scan makes equivalent mutants (a change that no caller can see); they survive, and a person then reads each survivor: an equivalent mutant is named below and removed, anything else is a hole of the gate and gets a row.

THE CHECK IN WHICH THE GATE MUST FAIL IS MEASURED, NOT TYPED: the module was generated with check 1 everywhere and the first run of the entry measured the check that sees each defect; the numbers were then
written by tools/apply_the_check_numbers_that_a_calibration_run_measured_to_a_generated_definitions_module_of_the_mutation_meta_test.py. That is weaker than a typed expectation (it cannot show that the gate
sees the defect for the reason that a person who understood the code would give), so the survivors and the checks that are not the obvious ones were read by a person (the notes are in DECISIONS F62).
NOTE FOR THE READER: the gate runs the tool inside check 1, so a defect that makes the tool fail or makes it exit with a nonzero status is seen in check 1 ("the packages tool exited with status N"); that is the
tool's own refusal and it is the first thing that a reader of a failure meets. Only a defect that leaves a tool that exits 0 and 3 with a wrong result is seen by the checks that read the result (2 to 7).

NOT PLANTED, AND WHY (the 49th row of the scan, removed by hand after the calibration run of 2026-12-18): `if __name__ == "__main__":` becomes `!=` (the last two lines of the tool, `sys.exit(main())`).
The gate loads the tool as a module, so with `!=` the tool would run `main()` and exit while it is being imported, with the arguments of whoever imports it. The machinery loads the gate under its own
driver, so the calibration run measured NOT_CLEAN (could_not_run: the argument parser of the tool, which ran at the import, read the arguments of that driver and ended with its usage text, naming the
program of the driver), which is not a verdict that the machinery can judge. The defect is real (a tool that does its work at import), and by reading the code (not by a run) a normal run of the gate with it would end at the import of the tool, before check 1, without the
line "=== ALL ... PASS ===", so the queue would judge the gate FAILED; but no CHECK of the gate sees it, and this entry cannot show it.

Gate C8.3 has 8 checks, all of which are run against each copy.
"""
from __future__ import annotations

from typing import List

from mutation_definitions_support_for_the_phase_7_gates import Mutation, plant_a_defect_that_the_gate_must_catch_in_the_named_checks as plant

BUILD_TOOL_FILE = "tools/build_the_two_packages_from_a_clean_export_and_install_each_alone.py"

MUTATIONS: List[Mutation] = [

  # ----- tools/build_the_two_packages_from_a_clean_export_and_install_each_alone.py: 48 mutations by operator (the scan made 49; the 49th is not planted, see "NOT PLANTED" at the head of this file)
  plant('c8_3_build_tool_compute_sha256_hexadecimal_of_file__state_update_dropped__1', 'the update of state `digest.update(block)` is not made',
        BUILD_TOOL_FILE, '      digest.update(block)\n', '      pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_run_a_command_and_keep_its_output__boolean_or_becomes_and__1', 'the `or` number 1 of the line `log_path.write_bytes((problem.stdout or b"") + b"\\nTIMED OUT after " + str(timeout_seconds).encode() + b" seco` becomes `and`',
        BUILD_TOOL_FILE, '    log_path.write_bytes((problem.stdout or b"") + b"\\nTIMED OUT after " + str(timeout_seconds).encode() + b" seconds\\n")\n', '    log_path.write_bytes((problem.stdout and b"") + b"\\nTIMED OUT after " + str(timeout_seconds).encode() + b" seconds\\n")  # MUTATION\n', 8),
  plant('c8_3_build_tool_run_a_command_and_keep_its_output__refusal_dropped__1', 'the refusal `raise PackagesToolRefusal(f"{label}: did not finish within {timeout_seconds} seconds (log: {log_path})")` is not made (the check before it decides nothing)',
        BUILD_TOOL_FILE, '    raise PackagesToolRefusal(f"{label}: did not finish within {timeout_seconds} seconds (log: {log_path})")\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_run_a_command_that_must_succeed__comparison_not_equals_becomes_equals__1', 'the comparison `!=` of the line `if finished.returncode != 0:` becomes `==`',
        BUILD_TOOL_FILE, '  finished = run_a_command_and_keep_its_output(label, command, working_directory, log_path, environment, timeout_seconds)\n  if finished.returncode != 0:\n', '  finished = run_a_command_and_keep_its_output(label, command, working_directory, log_path, environment, timeout_seconds)\n  if finished.returncode == 0:  # MUTATION\n', 1),
  plant('c8_3_build_tool_run_a_command_that_must_succeed__refusal_dropped__1', 'the refusal `raise PackagesToolRefusal(f"{label} failed with exit status {finished.returncode}; the last lines of its outpu` is not made (the check before it decides nothing)',
        BUILD_TOOL_FILE, '    raise PackagesToolRefusal(f"{label} failed with exit status {finished.returncode}; the last lines of its output:\\n    " + "\\n    ".join(tail))\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_make_the_environment_of_a_build__boolean_and_becomes_or__1', 'the `and` number 1 of the line `environment = {name: value for name, value in os.environ.items() if not name.startswith("AIRS_ZKPR_") and name` becomes `or`',
        BUILD_TOOL_FILE, '  environment = {name: value for name, value in os.environ.items() if not name.startswith("AIRS_ZKPR_") and name not in ("PYTHONPATH", "PYTHONHOME")}\n', '  environment = {name: value for name, value in os.environ.items() if not name.startswith("AIRS_ZKPR_") or name not in ("PYTHONPATH", "PYTHONHOME")}  # MUTATION\n', 8),
  plant('c8_3_build_tool_make_the_environment_of_a_build__negation_dropped__1', 'a `not` of the line `environment = {name: value for name, value in os.environ.items() if not name.startswith("AIRS_ZKPR_") and name` is dropped',
        BUILD_TOOL_FILE, '  environment = {name: value for name, value in os.environ.items() if not name.startswith("AIRS_ZKPR_") and name not in ("PYTHONPATH", "PYTHONHOME")}\n', '  environment = {name: value for name, value in os.environ.items() if name.startswith("AIRS_ZKPR_") and name not in ("PYTHONPATH", "PYTHONHOME")}  # MUTATION\n', 8),
  plant('c8_3_build_tool_make_the_environment_of_a_build__comparison_not_in_becomes_in__1', 'the comparison `not in` of the line `environment = {name: value for name, value in os.environ.items() if not name.startswith("AIRS_ZKPR_") and name` becomes `in`',
        BUILD_TOOL_FILE, '  environment = {name: value for name, value in os.environ.items() if not name.startswith("AIRS_ZKPR_") and name not in ("PYTHONPATH", "PYTHONHOME")}\n', '  environment = {name: value for name, value in os.environ.items() if not name.startswith("AIRS_ZKPR_") and name in ("PYTHONPATH", "PYTHONHOME")}  # MUTATION\n', 8),
  plant('c8_3_build_tool_make_the_environment_of_a_build__state_update_dropped__1', 'the update of state `environment.pop("FORCE_COLOR", None)` is not made',
        BUILD_TOOL_FILE, '  environment.pop("FORCE_COLOR", None)\n', '  pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_make_a_clean_export_of_the_release_files__boolean_and_becomes_or__1', 'the `and` number 1 of the line `if manifest_path.is_file() and master_readme_path.is_file():` becomes `or`',
        BUILD_TOOL_FILE, '  if manifest_path.is_file() and master_readme_path.is_file():\n', '  if manifest_path.is_file() or master_readme_path.is_file():  # MUTATION\n', 8),
  plant('c8_3_build_tool_make_a_clean_export_of_the_release_files__negation_dropped__1', 'a `not` of the line `if not (export_directory / "README.md").is_file():` is dropped',
        BUILD_TOOL_FILE, '  if not (export_directory / "README.md").is_file():\n', '  if (export_directory / "README.md").is_file():  # MUTATION\n', 1),
  plant('c8_3_build_tool_make_a_clean_export_of_the_release_files__refusal_dropped__1', 'the refusal `raise PackagesToolRefusal("the export has no README.md (pyproject.toml names it as the long description)", EXI` is not made (the check before it decides nothing)',
        BUILD_TOOL_FILE, '    raise PackagesToolRefusal("the export has no README.md (pyproject.toml names it as the long description)", EXIT_CODE_A_PRECONDITION_IS_MISSING)\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_build_the_python_distributions__comparison_not_equals_becomes_equals__1', 'the comparison `!=` of the line `if check.returncode != 0:` becomes `==`',
        BUILD_TOOL_FILE, '  if check.returncode != 0:\n', '  if check.returncode == 0:  # MUTATION\n', 1),
  plant('c8_3_build_tool_build_the_python_distributions__refusal_dropped__1', 'the refusal `raise PackagesToolRefusal("the packages need the `build` and `setuptools` packages that requirements-dev.txt p` is not made (the check before it decides nothing)',
        BUILD_TOOL_FILE, '    raise PackagesToolRefusal("the packages need the `build` and `setuptools` packages that requirements-dev.txt pins for Python 3.10 and later: run `make build-python-environments` and use the 3.12 environment", EXIT_CODE_A_PRECONDITION_IS_MISSING)\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_build_the_python_distributions__comparison_equals_becomes_not_equals__1', 'the comparison `==` of the line `wheels = [path for path in made if path.suffix == ".whl"]` becomes `!=`',
        BUILD_TOOL_FILE, '  wheels = [path for path in made if path.suffix == ".whl"]\n', '  wheels = [path for path in made if path.suffix != ".whl"]  # MUTATION\n', 1),
  plant('c8_3_build_tool_build_the_python_distributions__boolean_or_becomes_and__1', 'the `or` number 1 of the line `if len(wheels) != 1 or len(sdists) != 1:` becomes `and`',
        BUILD_TOOL_FILE, '  if len(wheels) != 1 or len(sdists) != 1:\n', '  if len(wheels) != 1 and len(sdists) != 1:  # MUTATION\n', 8),
  plant('c8_3_build_tool_build_the_python_distributions__comparison_not_equals_becomes_equals__2', 'the comparison `!=` of the line `if len(wheels) != 1 or len(sdists) != 1:` becomes `==`',
        BUILD_TOOL_FILE, '  if len(wheels) != 1 or len(sdists) != 1:\n', '  if len(wheels) == 1 or len(sdists) != 1:  # MUTATION\n', 1),
  plant('c8_3_build_tool_build_the_python_distributions__comparison_not_equals_becomes_equals__3', 'the comparison `!=` of the line `if len(wheels) != 1 or len(sdists) != 1:` becomes `==`',
        BUILD_TOOL_FILE, '  if len(wheels) != 1 or len(sdists) != 1:\n', '  if len(wheels) != 1 or len(sdists) == 1:  # MUTATION\n', 1),
  plant('c8_3_build_tool_build_the_python_distributions__refusal_dropped__2', 'the refusal `raise PackagesToolRefusal(f"python -m build made {[path.name for path in made]}; exactly one wheel and one sou` is not made (the check before it decides nothing)',
        BUILD_TOOL_FILE, '    raise PackagesToolRefusal(f"python -m build made {[path.name for path in made]}; exactly one wheel and one source distribution were expected")\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_build_the_npm_tarball__comparison_not_equals_becomes_equals__1', 'the comparison `!=` of the line `if len(tarballs) != 1:` becomes `==`',
        BUILD_TOOL_FILE, '  if len(tarballs) != 1:\n', '  if len(tarballs) == 1:  # MUTATION\n', 1),
  plant('c8_3_build_tool_build_the_npm_tarball__refusal_dropped__1', 'the refusal `raise PackagesToolRefusal(f"npm pack made {[path.name for path in tarballs]}; exactly one tarball was expected` is not made (the check before it decides nothing)',
        BUILD_TOOL_FILE, '    raise PackagesToolRefusal(f"npm pack made {[path.name for path in tarballs]}; exactly one tarball was expected")\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_fill_the_wheel_cache_when_it_does_not_hold_the_requirements__comparison_equals_becomes_not_equals__1', 'the comparison `==` of the line `if trial.returncode == 0:` becomes `!=`',
        BUILD_TOOL_FILE, '  if trial.returncode == 0:\n', '  if trial.returncode != 0:  # MUTATION\n', 8),
  plant('c8_3_build_tool_read_the_json_document_on_the_last_line__boolean_or_becomes_and__1', 'the `or` number 1 of the line `if not lines or not lines[-1].startswith("{"):` becomes `and`',
        BUILD_TOOL_FILE, '  if not lines or not lines[-1].startswith("{"):\n', '  if not lines and not lines[-1].startswith("{"):  # MUTATION\n', 8),
  plant('c8_3_build_tool_read_the_json_document_on_the_last_line__negation_dropped__1', 'a `not` of the line `if not lines or not lines[-1].startswith("{"):` is dropped',
        BUILD_TOOL_FILE, '  if not lines or not lines[-1].startswith("{"):\n', '  if lines or not lines[-1].startswith("{"):  # MUTATION\n', 1),
  plant('c8_3_build_tool_read_the_json_document_on_the_last_line__negation_dropped__2', 'a `not` of the line `if not lines or not lines[-1].startswith("{"):` is dropped',
        BUILD_TOOL_FILE, '  if not lines or not lines[-1].startswith("{"):\n', '  if not lines or lines[-1].startswith("{"):  # MUTATION\n', 1),
  plant('c8_3_build_tool_read_the_json_document_on_the_last_line__refusal_dropped__1', 'the refusal `raise PackagesToolRefusal(f"{label} printed no JSON document on its last line; its last lines:\\n    " + "\\n   ` is not made (the check before it decides nothing)',
        BUILD_TOOL_FILE, '    raise PackagesToolRefusal(f"{label} printed no JSON document on its last line; its last lines:\\n    " + "\\n    ".join(lines[-12:]))\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_read_the_json_document_on_the_last_line__refusal_dropped__2', 'the refusal `raise PackagesToolRefusal(f"{label}: the last line is not JSON: {lines[-1][:200]}")` is not made (the check before it decides nothing)',
        BUILD_TOOL_FILE, '    raise PackagesToolRefusal(f"{label}: the last line is not JSON: {lines[-1][:200]}")\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_install_the_tarball_alone_and_run_the_program__comparison_not_equals_becomes_equals__1', 'the comparison `!=` of the line `if finished.returncode != 0:` becomes `==`',
        BUILD_TOOL_FILE, '                                               log_directory / "npm_install.log", None, SECONDS_ALLOWED_FOR_AN_INSTALL_STEP)\n  if finished.returncode != 0:\n', '                                               log_directory / "npm_install.log", None, SECONDS_ALLOWED_FOR_AN_INSTALL_STEP)\n  if finished.returncode == 0:  # MUTATION\n', 1),
  plant('c8_3_build_tool_install_the_tarball_alone_and_run_the_program__comparison_in_becomes_not_in__1', 'the comparison `in` of the line `if any(text in output_text for text in TEXTS_THAT_SHOW_THAT_NO_NETWORK_AND_NO_CACHE_COULD_SUPPLY_A_PACKAGE):` becomes `not in`',
        BUILD_TOOL_FILE, '    if any(text in output_text for text in TEXTS_THAT_SHOW_THAT_NO_NETWORK_AND_NO_CACHE_COULD_SUPPLY_A_PACKAGE):\n', '    if any(text not in output_text for text in TEXTS_THAT_SHOW_THAT_NO_NETWORK_AND_NO_CACHE_COULD_SUPPLY_A_PACKAGE):  # MUTATION\n', 8),
  plant('c8_3_build_tool_install_the_tarball_alone_and_run_the_program__refusal_dropped__1', 'the refusal `raise PackagesToolRefusal("the npm install is IMPOSSIBLE here: neither the npm cache nor the registry could su` is not made (the check before it decides nothing)',
        BUILD_TOOL_FILE, '      raise PackagesToolRefusal("the npm install is IMPOSSIBLE here: neither the npm cache nor the registry could supply the dependencies (see the log); the check is NOT passed", EXIT_CODE_THE_NPM_INSTALL_WAS_IMPOSSIBLE_HERE)\n', '      pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_install_the_tarball_alone_and_run_the_program__refusal_dropped__2', 'the refusal `raise PackagesToolRefusal("npm install of the tarball failed; the last lines of its output:\\n    " + "\\n    ".` is not made (the check before it decides nothing)',
        BUILD_TOOL_FILE, '    raise PackagesToolRefusal("npm install of the tarball failed; the last lines of its output:\\n    " + "\\n    ".join(output_text.strip().splitlines()[-12:]))\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_install_the_tarball_alone_and_run_the_program__comparison_in_becomes_not_in__2', 'the comparison `in` of the line `return {"installed_packages": [line.split(":", 1)[-1] for line in listed.stdout.splitlines() if "node_modules"` becomes `not in`',
        BUILD_TOOL_FILE, '  return {"installed_packages": [line.split(":", 1)[-1] for line in listed.stdout.splitlines() if "node_modules" in line][:400], "program_exit_status": finished.returncode, "program_report": document}\n', '  return {"installed_packages": [line.split(":", 1)[-1] for line in listed.stdout.splitlines() if "node_modules" not in line][:400], "program_exit_status": finished.returncode, "program_report": document}  # MUTATION\n', 4),
  plant('c8_3_build_tool_install_the_tarball_alone_and_run_the_program__compared_word_changed__1', 'the word `node_modules` that the line `return {"installed_packages": [line.split(":", 1)[-1] for line in listed.stdout.splitlines() if "nod` compares with is another word',
        BUILD_TOOL_FILE, '  return {"installed_packages": [line.split(":", 1)[-1] for line in listed.stdout.splitlines() if "node_modules" in line][:400], "program_exit_status": finished.returncode, "program_report": document}\n', '  return {"installed_packages": [line.split(":", 1)[-1] for line in listed.stdout.splitlines() if "node_modules_changed" in line][:400], "program_exit_status": finished.returncode, "program_report": document}  # MUTATION\n', 4),
  plant('c8_3_build_tool_say_what_a_program_found_and_list_its_problems__comparison_not_equals_becomes_equals__1', 'the comparison `!=` of the line `if result["program_exit_status"] != 0:` becomes `==`',
        BUILD_TOOL_FILE, '  if result["program_exit_status"] != 0:\n', '  if result["program_exit_status"] == 0:  # MUTATION\n', 1),
  plant('c8_3_build_tool_say_what_a_program_found_and_list_its_problems__state_update_dropped__1', 'the update of state `problems.append(f"the {language} program exited with status {result[\'program_exit_status\']}")` is not made',
        BUILD_TOOL_FILE, '    problems.append(f"the {language} program exited with status {result[\'program_exit_status\']}")\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_say_what_a_program_found_and_list_its_problems__state_update_dropped__2', 'the update of state `problems.append(f"{language}: the module {module[\'module\']} did not import: {module[\'error\']}")` is not made',
        BUILD_TOOL_FILE, '    problems.append(f"{language}: the module {module[\'module\']} did not import: {module[\'error\']}")\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_say_what_a_program_found_and_list_its_problems__state_update_dropped__3', 'the update of state `problems.append(f"{language}: a side effect while importing: {effect}")` is not made',
        BUILD_TOOL_FILE, '    problems.append(f"{language}: a side effect while importing: {effect}")\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_say_what_a_program_found_and_list_its_problems__state_update_dropped__4', 'the update of state `problems.append(f"{language}: the public name {entry[\'name\']} did not resolve: {entry[\'error\']}")` is not made',
        BUILD_TOOL_FILE, '    problems.append(f"{language}: the public name {entry[\'name\']} did not resolve: {entry[\'error\']}")\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_say_what_a_program_found_and_list_its_problems__state_update_dropped__5', 'the update of state `problems.append(f"{language}: the public name {name} is not callable")` is not made',
        BUILD_TOOL_FILE, '    problems.append(f"{language}: the public name {name} is not callable")\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_say_what_a_program_found_and_list_its_problems__state_update_dropped__6', 'the update of state `problems.append(f"{language}: {file_name} / {mismatch[\'sequence\']} / {mismatch[\'case\']}: members that differ {` is not made',
        BUILD_TOOL_FILE, '      problems.append(f"{language}: {file_name} / {mismatch[\'sequence\']} / {mismatch[\'case\']}: members that differ {mismatch[\'members_that_differ\']}")\n', '      pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_main__comparison_is_not_becomes_is__1', 'the comparison `is not` of the line `the_export_is_kept_for_the_caller = arguments.export_directory is not None` becomes `is`',
        BUILD_TOOL_FILE, '  the_export_is_kept_for_the_caller = arguments.export_directory is not None\n', '  the_export_is_kept_for_the_caller = arguments.export_directory is None  # MUTATION\n', 1),
  plant('c8_3_build_tool_main__negation_dropped__1', 'a `not` of the line `if not arguments.only_build:` is dropped',
        BUILD_TOOL_FILE, '    if not arguments.only_build:\n', '    if arguments.only_build:  # MUTATION\n', 3),
  plant('c8_3_build_tool_main__state_update_dropped__1', 'the update of state `report["problems"].extend(say_what_a_program_found_and_list_its_problems("python", report["python_install"]))` is not made',
        BUILD_TOOL_FILE, '      report["problems"].extend(say_what_a_program_found_and_list_its_problems("python", report["python_install"]))\n', '      pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_main__state_update_dropped__2', 'the update of state `report["problems"].extend(say_what_a_program_found_and_list_its_problems("javascript", report["npm_install"]))` is not made',
        BUILD_TOOL_FILE, '        report["problems"].extend(say_what_a_program_found_and_list_its_problems("javascript", report["npm_install"]))\n', '        pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_main__comparison_not_equals_becomes_equals__1', 'the comparison `!=` of the line `if refusal.exit_code != EXIT_CODE_THE_NPM_INSTALL_WAS_IMPOSSIBLE_HERE:` becomes `==`',
        BUILD_TOOL_FILE, '        if refusal.exit_code != EXIT_CODE_THE_NPM_INSTALL_WAS_IMPOSSIBLE_HERE:\n', '        if refusal.exit_code == EXIT_CODE_THE_NPM_INSTALL_WAS_IMPOSSIBLE_HERE:  # MUTATION\n', 8),
  plant('c8_3_build_tool_main__state_update_dropped__3', 'the update of state `report["steps_not_done"].append(str(refusal))` is not made',
        BUILD_TOOL_FILE, '        report["steps_not_done"].append(str(refusal))\n', '        pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_main__state_update_dropped__4', 'the update of state `report["problems"].append(str(refusal))` is not made',
        BUILD_TOOL_FILE, '    report["problems"].append(str(refusal))\n', '    pass  # MUTATION\n', 8),
  plant('c8_3_build_tool_main__negation_dropped__2', 'a `not` of the line `if not the_export_is_kept_for_the_caller:` is dropped',
        BUILD_TOOL_FILE, '    if not the_export_is_kept_for_the_caller:\n', '    if the_export_is_kept_for_the_caller:  # MUTATION\n', 1),
]
