"""The defects that the mutation meta-test of gate C8.6 (the parameters and their provenance as a contract view; DECISIONS F61) plants in the gate's OWN code: in the decisions of its checks 1, 2, 3, 5, 6 and 7, in the
reader of the release manifest, and in the server and the synthetic world of its check 4. (The defects that are planted in the FETCH TOOL are the other entry of this gate, `c8_6_fetch_tool`, made by the generator of
operator mutations and read by a person.)

WHAT THE EXPECTED CHECK MEANS. The gate has eight checks and every planted defect is run against all eight. A defect that makes a check refuse something that is true of the real tree is seen by that check (the number
named). A defect that WEAKENS a check (a condition replaced by True, a comparison that no longer compares) changes nothing on the real tree: it is seen only by check 8, the negative controls, which plant damage in a
small copy of the tree and demand that the check named refuses it for the reason named. So most of the expected numbers below are 8: a weakened condition is caught if, and only if, one of the controls needs it.

EVERY WEAKENED CONDITION BELOW HAS ITS CONTROL. The first calibration of this entry (2026-12-18, 74 planted defects) found that 29 conditions of the checks had no control in check 8: the gate would have accepted a
tree without them. For each of those a control was added to `PLANTED_DAMAGE_TO_THE_VIEW` (26 new rows), and the entry then caught every defect.

WHAT IS NOT PLANTED.
  - The comparison of each page with what `tools/build_circuit_parameters.py` writes (check 5, master tree only): the control copies have no maker to compare with, so a defect that skips it can be seen only by damaging a
    page of the real tree, which a gate must never do. The comparison is seen to work by the gate's real run (a page edited by hand makes check 5 fail) and by gate C1.1, which compares the pages with the maker as well.
  - A weakened assertion of the controls themselves (the refusal's reason `fragment in str(refusal)`, the `raise` for a damage that was NOT refused, the pristine copy passing every check first) and a weakened assertion of
    the cases of check 4 (`CaseRecorder.expect`): every control and every case satisfies them as they stand, so a defect that weakens one of them survives by construction. What shows that each of them is needed is a
    defect in the check or the tool that they watch, and the defects below, and those of the entry `c8_6_fetch_tool`, do that.
  - A defect in the server of the gate that no case asks for (the behaviours are `right bytes`, `one wrong byte`, `too few bytes`, `too many bytes`, `redirect`, `dropped connection`, `not found`; each is planted below).
"""
from __future__ import annotations

from pathlib import Path
from typing import FrozenSet, List, Set, Tuple

GATE_FILE = "gates/" + next((Path(__file__).resolve().parent.parent / "gates").glob("gate_c8_6_*.py")).name


def one_defect_in_the_gate(name: str, what_real_defect_it_stands_for: str, old_text_that_appears_once: str, new_text: str, checks_in_which_the_gate_must_fail: Set[int]) -> Tuple:
  return (name, what_real_defect_it_stands_for, GATE_FILE, old_text_that_appears_once, new_text, checks_in_which_the_gate_must_fail)


def a_condition_that_is_always_true(name: str, what_real_defect_it_stands_for: str, text_of_the_call_up_to_and_including_its_condition: str, text_that_follows_the_condition_up_to_the_end_of_the_unique_fragment: str,
                                    checks_in_which_the_gate_must_fail: FrozenSet[int] = frozenset({8})) -> Tuple:
  """`require(CONDITION, message...` becomes `require(True, message...`: the check no longer demands what it demanded. `text_of_the_call_up_to_and_including_its_condition` must start with `require(` and end with the condition and a comma."""
  assert text_of_the_call_up_to_and_including_its_condition.startswith("require(") and text_of_the_call_up_to_and_including_its_condition.endswith(",")
  return one_defect_in_the_gate(name, what_real_defect_it_stands_for, text_of_the_call_up_to_and_including_its_condition + text_that_follows_the_condition_up_to_the_end_of_the_unique_fragment,
                                "require(True," + text_that_follows_the_condition_up_to_the_end_of_the_unique_fragment, checks_in_which_the_gate_must_fail)


DEFINITIONS_OF_THE_GATES_OWN_DECISIONS: List[Tuple] = [
  # ------------------------------------------------------------------------------------------------------------------------------------------------ the reader of the release manifest
  one_defect_in_the_gate("manifest_reader_forgets_what_the_manifest_leaves_out", "a reading of the release manifest that ignores its list of exclusions, so every proving key looks carried",
                         "return any(pattern.match(relative_path_with_slashes) for pattern in include_patterns) and not any(pattern.match(relative_path_with_slashes) for pattern in exclude_patterns)",
                         "return any(pattern.match(relative_path_with_slashes) for pattern in include_patterns)", {3}),
  one_defect_in_the_gate("manifest_reader_forgets_what_the_manifest_includes", "a reading of the release manifest that ignores its list of inclusions, so a file that the manifest does not name looks carried",
                         "return any(pattern.match(relative_path_with_slashes) for pattern in include_patterns) and not any(pattern.match(relative_path_with_slashes) for pattern in exclude_patterns)",
                         "return not any(pattern.match(relative_path_with_slashes) for pattern in exclude_patterns)", {8}),
  one_defect_in_the_gate("manifest_reader_carries_what_is_included_or_not_excluded", "a reading of the release manifest in which `and` is `or`, so everything that is included OR not excluded is carried",
                         "return any(pattern.match(relative_path_with_slashes) for pattern in include_patterns) and not any(pattern.match(relative_path_with_slashes) for pattern in exclude_patterns)",
                         "return any(pattern.match(relative_path_with_slashes) for pattern in include_patterns) or not any(pattern.match(relative_path_with_slashes) for pattern in exclude_patterns)", {3}),
  one_defect_in_the_gate("manifest_reader_takes_the_exclusions_from_the_inclusions", "a reading of the release manifest that compiles its list of inclusions twice, so nothing that is included is carried",
                         'exclude_patterns = [release_tool.convert_glob_pattern_to_regular_expression(text) for text in manifest["exclude"]]',
                         'exclude_patterns = [release_tool.convert_glob_pattern_to_regular_expression(text) for text in manifest["include"]]', {3}),
  one_defect_in_the_gate("hash_of_a_file_does_not_read_the_file", "a SHA-256 function that never feeds the file into the digest, so every file has the hash of nothing",
                         "      digest.update(piece)", "      pass", {2}),
  one_defect_in_the_gate("build_list_reader_takes_the_entries_that_have_no_directory", "a reader of the build list that takes the circuits without a parameters directory instead of those with one",
                         'if "parameters_directory" in entry)', 'if "parameters_directory" not in entry)', {1}),
  a_condition_that_is_always_true("page_reader_does_not_demand_the_page", "a reader of the pages that does not refuse a page that is not there (check 5 then fails with a file error, not a refusal)",
                                  "require(page_path.is_file(),", ' f"parameters/{directory_name}/PROVENANCE.md does not exist")'),
  # ------------------------------------------------------------------------------------------------------------------------------------------------ check 1: the eight directories
  a_condition_that_is_always_true("check_1_does_not_compare_the_build_list_with_the_expected_names", "a check that accepts a build list that names other parameter directories than the eight",
                                  "require(names_in_the_build_list == sorted(NAMES_OF_THE_EIGHT_PARAMETER_DIRECTORIES),", ' f"the build list names the parameter directories'),
  a_condition_that_is_always_true("check_1_does_not_compare_the_directories_on_the_disk_with_the_build_list", "a check that accepts a directory under parameters/ that the build list does not name",
                                  "require(names_on_the_disk == names_in_the_build_list,", ' f"the directories under parameters/ are'),
  a_condition_that_is_always_true("check_1_does_not_demand_the_verify_tool", "a check that accepts a tree without the tool that every page tells the reader to run",
                                  'require((project_root / "tools" / "verify_circuit_parameters.py").is_file(),', ' "tools/verify_circuit_parameters.py, which every provenance page names'),
  a_condition_that_is_always_true("check_1_does_not_demand_the_three_files_of_a_directory", "a check that accepts a directory without its page, its record or its verification key",
                                  "require((directory / required_file_name).is_file(),", ' f"parameters/{directory_name}/{required_file_name} does not exist"'),
  a_condition_that_is_always_true("check_1_does_not_compare_the_format_of_the_record", "a check that accepts a record of another format",
                                  'require(record.get("record_format") == RECORD_FORMAT_NAME,', " f\"{directory_name}: the record's format is"),
  a_condition_that_is_always_true("check_1_does_not_compare_the_directory_that_the_record_names", "a check that accepts a record that names another directory (a record copied from one directory into another)",
                                  'require(record.get("parameters_directory") == directory_name,', ' f"{directory_name}: the record names the directory'),
  a_condition_that_is_always_true("check_1_does_not_compare_the_circuit_that_the_record_names", "a check that accepts a record of another circuit",
                                  'require(record.get("circuit_name") == circuit_name,', ' f"{directory_name}: the record names the circuit'),
  a_condition_that_is_always_true("check_1_does_not_compare_the_files_that_the_record_hashes", "a check that accepts a record that hashes other files than the circuit's three",
                                  'require(sorted(record["installed_files_sha256"]) == names_of_the_three_files,', " f\"{directory_name}: the record's hashes name"),
  a_condition_that_is_always_true("check_1_does_not_compare_the_files_that_the_record_gives_a_size", "a check that accepts a record that gives the size of other files than the circuit's two proving files",
                                  'require(sorted(record["installed_file_bytes"]) == sorted([circuit_name + ".wasm", circuit_name + ".zkey"]),', " f\"{directory_name}: the record's sizes name"),
  a_condition_that_is_always_true("check_1_does_not_look_at_the_form_of_a_hash", "a check that accepts a hash in upper case or of another length",
                                  'require(re.fullmatch(r"[0-9a-f]{64}", str(recorded_hash)) is not None,', ' f"{directory_name}: the hash of {file_name} is not 64 lower-case hexadecimal digits")'),
  a_condition_that_is_always_true("check_1_does_not_look_at_the_form_of_a_size", "a check that accepts a size of zero, a negative size, a fraction or a text",
                                  "require(isinstance(recorded_size, int) and not isinstance(recorded_size, bool) and recorded_size > 0,", ' f"{directory_name}: the size of {file_name} is not a positive integer")'),
  a_condition_that_is_always_true("check_1_does_not_demand_the_main_source", "a check that accepts a record whose main source is not in the tree",
                                  'require((project_root / str(record["main_source"])).is_file(),', " f\"{directory_name}: the main source"),
  a_condition_that_is_always_true("check_1_does_not_look_at_the_kind_of_setup", "a check that accepts a record that no longer calls the setup development only",
                                  'require(str(record.get("setup_kind", "")).startswith("DEVELOPMENT ONLY, NOT A CEREMONY"),', ' f"{directory_name}: the record does not call the setup'),
  a_condition_that_is_always_true("check_1_does_not_look_at_the_protocol_of_the_key", "a check that accepts a verification key of another protocol or another curve",
                                  'require(verification_key.get("protocol") == "groth16" and verification_key.get("curve") == "bn128",', ' f"{directory_name}: the verification key is not a Groth16 key on bn128")'),
  one_defect_in_the_gate("check_1_accepts_a_key_of_either_the_protocol_or_the_curve", "a check of the key that needs the protocol OR the curve to be right (and instead of or)",
                         'verification_key.get("protocol") == "groth16" and verification_key.get("curve") == "bn128"', 'verification_key.get("protocol") == "groth16" or verification_key.get("curve") == "bn128"', {8}),
  one_defect_in_the_gate("check_1_counts_the_public_signals_without_the_outputs", "a check that takes the public inputs of a circuit for all its public signals",
                         'number_of_public_signals = int(record["public_input_count"]) + int(record["output_count"])', 'number_of_public_signals = int(record["public_input_count"])', {1}),
  a_condition_that_is_always_true("check_1_does_not_compare_the_public_signals", "a check that accepts a verification key with another number of public signals than its record",
                                  'require(int(verification_key["nPublic"]) == number_of_public_signals,', ' f"{directory_name}: the verification key has'),
  # ------------------------------------------------------------------------------------------------------------------------------------------------ check 2: the records equal the files
  a_condition_that_is_always_true("check_2_accepts_any_absent_file", "a check that accepts the absence of a page, a record or a verification key (only a proving file may be absent)",
                                  "require(file_name.endswith(SUFFIXES_OF_THE_PROVING_FILES),", ' f"parameters/{directory_name}/{file_name} is absent'),
  # (an INVERTED condition, not a weakened one: on the real tree the files whose record has no size are now compared with None, so check 2 itself fails on the real tree: first run of this entry, 2026-12-18, "parameters/
  # r1-level-b-p256-hardware-key/verification_key.json has 4727 bytes, the record says None". The weakening of the same condition is `check_2_does_not_compare_the_size` below, which only a control of check 8 sees.)
  one_defect_in_the_gate("check_2_does_not_look_at_the_recorded_size", "a check that compares the size of a file with its record only when the record has no size",
                         "      if recorded_size is not None:", "      if recorded_size is None:", {2}),
  a_condition_that_is_always_true("check_2_does_not_compare_the_size", "a check that accepts a file that is one byte too short",
                                  "require(path.stat().st_size == recorded_size,", ' f"parameters/{directory_name}/{file_name} has'),
  a_condition_that_is_always_true("check_2_does_not_compare_the_hash", "a check that accepts a file with one flipped byte",
                                  "require(sha256_hexadecimal_of_a_file(path) == recorded_hash,", ' f"parameters/{directory_name}/{file_name} does not equal the record'),
  a_condition_that_is_always_true("check_2_does_not_refuse_a_half_downloaded_file", "a check that accepts a `.part` file left behind by a fetch that did not finish",
                                  "require(not stray_part_files,", ' f"a half-downloaded file is left behind'),
  a_condition_that_is_always_true("check_2_does_not_count_the_proving_files", "a check that accepts records that name fewer (or more) than the sixteen proving files",
                                  "require(len(names_of_the_proving_files) == NUMBER_OF_THE_PROVING_FILES_NAMED_BY_THE_RECORDS,", ' f"the records name {len(names_of_the_proving_files)} proving files'),
  # ------------------------------------------------------------------------------------------------------------------------------------------------ check 3: the rule of what a checkout carries
  one_defect_in_the_gate("check_3_leaves_out_a_key_of_exactly_the_limit", "a rule of ten mebibytes that carries a file under it and leaves out a file of exactly that size, as `<=` instead of `<`",
                         "must_be_carried = recorded_size < NUMBER_OF_BYTES_FROM_WHICH_A_PROVING_FILE_IS_LEFT_OUT_OF_THE_REPOSITORY", "must_be_carried = recorded_size <= NUMBER_OF_BYTES_FROM_WHICH_A_PROVING_FILE_IS_LEFT_OUT_OF_THE_REPOSITORY", {8}),
  a_condition_that_is_always_true("check_3_does_not_demand_a_small_key_in_the_tree", "a check that accepts a checkout that lacks a proving key that the rule says every checkout carries",
                                  "require((project_root / relative_path).is_file(),", ' f"{relative_path} has {recorded_size} bytes'),
  a_condition_that_is_always_true("check_3_does_not_compare_the_manifest_with_the_rule", "a check that accepts a manifest that carries what the rule leaves out, or leaves out what the rule carries",
                                  "require(carried_by_the_manifest == must_be_carried,", ' f"{relative_path}: the rule says'),
  a_condition_that_is_always_true("check_3_does_not_demand_that_the_manifest_carries_the_pages_and_keys", "a check that accepts a manifest that leaves out a page, a record or a verification key",
                                  "require(tell_whether_a_manifest_carries_a_path(patterns, relative_path),", ' f"{relative_path} must always be carried'),
  a_condition_that_is_always_true("check_3_does_not_refuse_a_file_that_the_manifest_leaves_out_wrongly", "a check that accepts a manifest that leaves out a file of parameters/ that no record names as too large",
                                  "require(not files_that_the_manifest_leaves_out_and_that_the_rule_does_not,", ' f"the release manifest leaves out files of parameters/'),
  one_defect_in_the_gate("check_3_accepts_every_file_as_a_leftover_of_python", "a list of the files that a manifest may leave out of parameters/ that has `__pycache__` for every path (a condition that is always true)",
                         'or "__pycache__" in relative_path:', "or True:", {8}),
  a_condition_that_is_always_true("check_3_does_not_demand_that_the_manifest_leaves_out_the_powers_of_tau", "a check that accepts a manifest that would put a powers-of-tau file (gigabytes) into the release",
                                  'require("**/*.ptau" in manifest_patterns_text,', ' "the release manifest does not leave out the powers-of-tau files'),
  # ------------------------------------------------------------------------------------------------------------------------------------------------ check 5: the pages
  a_condition_that_is_always_true("check_5_does_not_demand_the_first_sentence", "a check that accepts a page without the sentence that says development only, not a ceremony",
                                  "require(NAME_OF_THE_SENTENCE_THAT_THE_PAGES_OPEN_WITH in page,", " f\"{where} does not say {NAME_OF_THE_SENTENCE_THAT_THE_PAGES_OPEN_WITH}\")"),
  a_condition_that_is_always_true("check_5_does_not_demand_one_contribution", "a check that accepts a page that does not say that the setup was one local contribution",
                                  'require("ONE local phase-2 contribution" in page,', ' f"{where} does not say that the setup was ONE'),
  a_condition_that_is_always_true("check_5_does_not_demand_the_verify_command", "a check that accepts a page that does not tell the reader how to check the files",
                                  'require("python tools/verify_circuit_parameters.py" in page,', ' f"{where} does not name python tools/verify_circuit_parameters.py")'),
  a_condition_that_is_always_true("check_5_does_not_demand_the_warning", "a check that accepts a page that does not say that the files must not protect anything",
                                  'require("must not be used to protect anything" in page,', ' f"{where} does not say that the files must not be used'),
  a_condition_that_is_always_true("check_5_does_not_count_the_lines_about_a_file", "a check that accepts a page with no line, or two lines, about a file",
                                  "require(len(bullet_lines) == 1,", ' f"{where} has {len(bullet_lines)} lines that describe'),
  a_condition_that_is_always_true("check_5_does_not_demand_the_size_in_the_line_of_a_file", "a check that accepts a line about a file that gives another size than the record",
                                  'require(f"{recorded_size} bytes" in bullet_lines[0],', ' f"{where}: the line about {file_name} does not give its size'),
  a_condition_that_is_always_true("check_5_does_not_compare_the_left_out_sentence_with_the_size", "a check that accepts a line that says a file is kept when it is left out, or left out when it is kept",
                                  "require((TEXT_THAT_A_PAGE_SAYS_ABOUT_A_FILE_THAT_THE_RELEASE_LEAVES_OUT in bullet_lines[0]) == is_left_out,", "\n              f\"{where}: the line about {file_name} ({recorded_size} bytes)"),
  a_condition_that_is_always_true("check_5_does_not_demand_the_command_in_the_line_of_a_left_out_file", "a check that accepts a line about a left-out proving key that does not say that `make parameters` fetches it",
                                  'require("`make parameters`" in bullet_lines[0] and "parameter_files_record.json" in bullet_lines[0],', ' f"{where}: the line about {file_name} does not say that `make parameters` fetches it'),
  a_condition_that_is_always_true("check_5_does_not_compare_the_first_instruction_with_the_files_left_out", "a check that accepts a page that does not tell the reader to run `make parameters` first when a file is left out (or tells it when none is)",
                                  'require(("run `make parameters` first" in page) == any_file_is_left_out,', " f\"{where}: the page {'does not tell' if any_file_is_left_out else 'tells'} the reader"),
  a_condition_that_is_always_true("check_5_does_not_demand_an_upstream_that_the_manifest_lists", "a check that accepts a circuit that includes an upstream that circuits/third_party/MANIFEST.json does not list",
                                  "require(name in sources_by_name,", " f\"{where}: the circuit includes the vendored upstream '{name}'"),
  a_condition_that_is_always_true("check_5_does_not_demand_the_section_of_the_upstreams", "a check that accepts a page without the section of the upstream notices when its circuit includes an upstream",
                                  "require(HEADING_OF_THE_UPSTREAM_SECTION_OF_A_PAGE in page,", " f\"{where} does not carry the section"),
  a_condition_that_is_always_true("check_5_does_not_refuse_the_section_where_no_upstream_is_included", "a check that accepts the section of the upstream notices on the page of a circuit that includes none",
                                  "require(HEADING_OF_THE_UPSTREAM_SECTION_OF_A_PAGE not in page,", " f\"{where} carries the section"),
  a_condition_that_is_always_true("check_5_does_not_demand_the_name_of_an_upstream_in_the_notice", "a check that accepts a section that does not name one of the upstreams that its circuit includes",
                                  "require(page_names_it,", " f\"{where} does not name the upstream circuit"),
  a_condition_that_is_always_true("check_5_does_not_demand_the_facts_of_a_notice", "a check that accepts a notice without its repository, its commit or its licence",
                                  "require(str(source[fact_name]) in page,", " f\"{where}: the notice for '{name}' does not give its"),
  a_condition_that_is_always_true("check_5_does_not_demand_the_facts_of_a_nested_repository", "a check that accepts a notice that does not give the commit of the repository nested in the upstream",
                                  "require(str(nested[fact_name]) in page,", " f\"{where}: the notice for '{name}' does not give the"),
  a_condition_that_is_always_true("check_5_does_not_refuse_a_notice_of_an_upstream_that_is_not_included", "a check that accepts a notice for an upstream that the circuit does not include",
                                  'require(not page_names_it and str(source["upstream_repository_url"]) not in page,', ' f"{where} names the upstream circuit'),
  one_defect_in_the_gate("second_scan_does_not_know_the_directory_of_the_upstreams", "the second scan of the includes of a circuit that looks for another directory than circuits/third_party/",
                         '.startswith("circuits/third_party/")), None)', '.startswith("circuits/third_party_/")), None)', {5}),
  one_defect_in_the_gate("second_scan_names_the_upstream_by_the_wrong_part_of_the_path", "the second scan of the includes that takes the second part of the path for the name of the upstream",
                         'name = vendored.replace(os.sep, "/").split("/")[2]', 'name = vendored.replace(os.sep, "/").split("/")[1]', {5}),
  # ------------------------------------------------------------------------------------------------------------------------------------------------ check 6: the sentences
  a_condition_that_is_always_true("check_6_does_not_demand_development_only_in_the_readme", "a check that accepts a README that no longer says that the proving parameters are for development only",
                                  'require(re.search(r"proving parameters[^.]*for development only", squeezed_readme_text) is not None,', ' f"{readme_name} does not say that the proving parameters are for development only")'),
  a_condition_that_is_always_true("check_6_does_not_demand_a_single_contribution_in_the_readme", "a check that accepts a README that no longer says that the parameters come from a single local contribution",
                                  'require("single local setup contribution" in squeezed_readme_text,', ' f"{readme_name} does not say that the parameters come from a single local setup contribution")'),
  a_condition_that_is_always_true("check_6_does_not_demand_no_public_ceremony_in_the_readme", "a check that accepts a README that no longer says that the setup was not a public ceremony",
                                  'require("not a public ceremony" in squeezed_readme_text,', ' f"{readme_name} does not say that the setup was not a public ceremony")'),
  one_defect_in_the_gate("check_6_needs_only_the_parameters_warning_in_a_description", "a check of the package descriptions that demands the warning about the parameters and forgets the warning about the review",
                         'require("development parameters" in description and "not independently reviewed" in description,', 'require("development parameters" in description,', {8}),
  one_defect_in_the_gate("check_6_needs_only_the_review_warning_in_a_description", "a check of the package descriptions that demands the warning about the review and forgets the warning about the parameters",
                         'require("development parameters" in description and "not independently reviewed" in description,', 'require("not independently reviewed" in description,', {8}),
  # ------------------------------------------------------------------------------------------------------------------------------------------------ check 7: the assets
  a_condition_that_is_always_true("check_7_does_not_refuse_two_contents_for_one_asset_name", "a check that accepts two records that give one asset name two different contents",
                                  "require(content_by_asset_name[file_name][:2] == content[:2],", ' f"two records ({content_by_asset_name[file_name][2]} and {directory_name}) name the asset'),
  a_condition_that_is_always_true("check_7_does_not_count_the_assets", "a check that accepts records that name fewer (or more) than the sixteen assets of the release",
                                  "require(len(content_by_asset_name) == NUMBER_OF_THE_PROVING_FILES_NAMED_BY_THE_RECORDS,", ' f"the records name {len(content_by_asset_name)} distinct assets'),
  a_condition_that_is_always_true("check_7_does_not_compare_the_versions_of_the_two_packages", "a check that accepts an npm package and a Python package of different versions",
                                  "require(package_version_of_npm == package_version_of_python,", ' f"the npm package is version'),
  a_condition_that_is_always_true("check_7_does_not_compare_the_default_address_with_the_version", "a check that accepts a fetch tool whose default address is the release of another tag than the version of the packages",
                                  "require(address_match.group(1) == expected_address,", " f\"the fetch tool's default address is"),
  a_condition_that_is_always_true("check_7_does_not_demand_the_makefile_targets", "a check that accepts a Makefile without the target that fetches, checks or prepares the assets (the check then fails on the missing recipe, not by a refusal)",
                                  "require(match is not None,", " f\"the Makefile has no target"),
  a_condition_that_is_always_true("check_7_does_not_demand_the_fetch_tool_in_the_recipe", "a check that accepts a Makefile target that does not run the fetch tool",
                                  'require("fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py" in recipe_text,', ' f"the Makefile target'),
  a_condition_that_is_always_true("check_7_does_not_demand_the_argument_in_the_recipe", "a check that accepts a Makefile target that does not pass the argument that makes it do its job",
                                  "require(argument_that_it_must_pass in recipe_text,", ' f"the Makefile target'),
  one_defect_in_the_gate("check_7_does_not_expect_the_check_argument_of_the_check_target", "a table of the Makefile targets that expects no argument of the target that checks the files",
                         '("parameters-check", "--check")', '("parameters-check", None)', {8}),
  one_defect_in_the_gate("check_7_does_not_expect_the_argument_of_the_upload_target", "a table of the Makefile targets that expects no argument of the target that prepares the assets for the upload",
                         '("proving-key-assets-for-upload", "--prepare-assets-directory")', '("proving-key-assets-for-upload", None)', {8}),
  # ------------------------------------------------------------------------------------------------------------------------------------------------ check 4: the server and the world of the gate (a defect here makes the cases of check 4 fail)
  one_defect_in_the_gate("server_wrong_byte_is_the_right_byte", "a server whose `one wrong byte` behaviour sends the right bytes, so that no case shows that a wrong byte is refused",
                         "self.send_the_body(bytes([body[0] ^ 1]) + body[1:])", "self.send_the_body(body)", {4}),
  one_defect_in_the_gate("server_too_few_bytes_is_all_the_bytes", "a server whose `too few bytes` behaviour sends everything",
                         "shorter = body[:len(body) // 2]", "shorter = body", {4}),
  one_defect_in_the_gate("server_too_many_bytes_is_the_right_number", "a server whose `too many bytes` behaviour sends exactly the bytes",
                         'self.send_the_body(body + b"EXTRA-TEST-DATA")', "self.send_the_body(body)", {4}),
  one_defect_in_the_gate("server_dropped_connection_is_a_complete_answer", "a server whose `dropped connection` behaviour sends the whole body",
                         "send_only_this_many_bytes=len(body) // 2)", "send_only_this_many_bytes=len(body))", {4}),
  one_defect_in_the_gate("server_redirect_is_a_success", "a server whose `redirect` behaviour answers 200 with an empty body instead of 302",
                         "self.send_response(302)", "self.send_response(200)", {4}),
  one_defect_in_the_gate("c8_6_server_does_not_record_what_it_was_asked", "a server that does not record what it was asked, so that every case that says `nothing was asked` is empty by construction",
                         'state.requests.append({"method": "GET", "path": self.path, "headers": {key.lower(): value for key, value in self.headers.items()}})', "pass", {4}),
  one_defect_in_the_gate("server_records_the_header_names_as_sent", "a server that does not make the names of the headers it recorded lower case, so that a credential sent as `Authorization` is not seen by the lower-case list of names",
                         'state.requests.append({"method": "GET", "path": self.path, "headers": {key.lower(): value for key, value in self.headers.items()}})',
                         'state.requests.append({"method": "GET", "path": self.path, "headers": {key: value for key, value in self.headers.items()}})', {4}),
  one_defect_in_the_gate("synthetic_file_is_one_byte_short", "a maker of synthetic files that makes one byte too few, so every faithful fetch of the gate fails the size check",
                         'return b"".join(blocks)[:length]', 'return b"".join(blocks)[:length - 1]', {4}),
]
