"""The planted defects of gate C8.6 in the FETCH TOOL (tools/fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py), made by OPERATOR; used by tools/mutation_checks_of_the_phase_8_gates.py (entry c8_6_fetch_tool).

HOW THEY WERE MADE. The tool is one file of dense checks (what to refuse in a URL, in a record, in a download, in a file that is already there), so the list is a scan with the standard operators of mutation
testing, because a scan does not forget a line that a person would not think of: a comparison moved by one step or turned over, `and` and `or` exchanged, a `not` dropped, a refusal replaced by `pass`, a
statement that only updates state replaced by `pass` (the method and the generator: tools/generate_operator_mutations_of_python_recipe_files_for_the_mutation_meta_test.py). A scan makes equivalent mutants (a
change that no caller can see); they survive, and a person then reads each survivor: an equivalent mutant is named below and removed, anything else is a hole of the gate and gets a row.

THE CHECK IN WHICH THE GATE MUST FAIL IS MEASURED, NOT TYPED: the module was generated with check 1 everywhere and the first run of the entry measured the check that sees each defect; the numbers were
then written by tools/apply_the_check_numbers_that_a_calibration_run_measured_to_a_generated_definitions_module_of_the_mutation_meta_test.py. That is weaker than a typed expectation (it cannot show that the
gate sees the defect for the reason that a person who understood the code would give), so the survivors and the checks that are not the obvious ones were read by a person (the notes are in DECISIONS F61).

THE SURVIVORS OF THE FIRST RUN, READ BY A PERSON (2026-12-17): 63 defects were planted, 52 were caught and 11 survived. TWO ARE EQUIVALENT and were removed from this module: (1) `<` made `<=` in
`if free_bytes < size + 64 MiB:` differs only when the free space of the disk equals the size plus 64 MiB exactly, which a test through the command line cannot set up; (2) the second refusal of
`prepare_the_directory_of_assets_for_upload` ("the assets directory must not be one of the parameter directories") cannot be reached: a parameter directory always holds its record, so it is never empty, and the
first refusal ("exists and is not empty") speaks first; the second is a second line of defence for the day that the first is changed. THE OTHER NINE WERE HOLES OF THE GATE (a refusal that no case reached: a parameters
directory that does not exist, one that holds no record, no room on the disk; an `or` that no case could tell from `and`: a name with a separator or with a leading dot, a size that is zero or not a whole number,
a user name alone or a password alone in the URL, a directory without a record beside the right ones; a line of progress that no case read): cases (m) to (q) were added to check 4 of the gate, and the nine rows
were then measured again with --only (their check numbers are written by the apply tool).

Gate C8.6 has 8 checks; the checks that drive the fetch tool are 4 (its command line against a server of the gate), 7 (the Makefile targets call it) and 8 (negative controls). All 8 are run against each copy.
"""
from __future__ import annotations

from typing import List

from mutation_definitions_support_for_the_phase_7_gates import Mutation, plant_a_defect_that_the_gate_must_catch_in_the_named_checks as plant

FETCH_TOOL_FILE = "tools/fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py"

MUTATIONS: List[Mutation] = [

  # ----- tools/fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py: 63 mutations by operator
  plant('c8_6_fetch_tool_sha256_hexadecimal_of_a_file_read_in_pieces__negation_dropped__1', 'a `not` of the line `if not piece:` is dropped',
        FETCH_TOOL_FILE, '      piece = stream.read(NUMBER_OF_BYTES_READ_AT_A_TIME)\n      if not piece:\n', '      piece = stream.read(NUMBER_OF_BYTES_READ_AT_A_TIME)\n      if piece:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_sha256_hexadecimal_of_a_file_read_in_pieces__state_update_dropped__1', 'the update of state `digest.update(piece)` is not made',
        FETCH_TOOL_FILE, '        return digest.hexdigest()\n      digest.update(piece)\n', '        return digest.hexdigest()\n      pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__negation_dropped__1', 'a `not` of the line `if not parameters_root_directory.is_dir():` is dropped',
        FETCH_TOOL_FILE, '  if not parameters_root_directory.is_dir():\n', '  if parameters_root_directory.is_dir():  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__refusal_dropped__1', 'the refusal `raise FetchRefused(f"the parameters directory {parameters_root_directory} does not exist")` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '    raise FetchRefused(f"the parameters directory {parameters_root_directory} does not exist")\n', '    pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__boolean_and_becomes_or__1', 'the `and` number 1 of the line `directories_with_a_record = sorted(path for path in parameters_root_directory.iterdir() if path.is_dir() and (` becomes `or`',
        FETCH_TOOL_FILE, '  directories_with_a_record = sorted(path for path in parameters_root_directory.iterdir() if path.is_dir() and (path / NAME_OF_THE_PARAMETER_RECORD_FILE).is_file())\n', '  directories_with_a_record = sorted(path for path in parameters_root_directory.iterdir() if path.is_dir() or (path / NAME_OF_THE_PARAMETER_RECORD_FILE).is_file())  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__comparison_not_in_becomes_in__1', 'the comparison `not in` of the line `if wanted_name not in known_names:` becomes `in`',
        FETCH_TOOL_FILE, '      if wanted_name not in known_names:\n', '      if wanted_name in known_names:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__refusal_dropped__2', 'the refusal `raise FetchRefused(f"--only names \'{wanted_name}\', which is not a parameter directory with a record; the direc` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '        raise FetchRefused(f"--only names \'{wanted_name}\', which is not a parameter directory with a record; the directories are: {\', \'.join(sorted(known_names))}")\n', '        pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__comparison_in_becomes_not_in__1', 'the comparison `in` of the line `directories_with_a_record = [directory for directory in directories_with_a_record if directory.name in names_o` becomes `not in`',
        FETCH_TOOL_FILE, '    directories_with_a_record = [directory for directory in directories_with_a_record if directory.name in names_of_the_directories_to_take]\n', '    directories_with_a_record = [directory for directory in directories_with_a_record if directory.name not in names_of_the_directories_to_take]  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__negation_dropped__2', 'a `not` of the line `if not directories_with_a_record:` is dropped',
        FETCH_TOOL_FILE, '  if not directories_with_a_record:\n', '  if directories_with_a_record:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__refusal_dropped__3', 'the refusal `raise FetchRefused(f"no {NAME_OF_THE_PARAMETER_RECORD_FILE} was found under {parameters_root_directory}")` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '    raise FetchRefused(f"no {NAME_OF_THE_PARAMETER_RECORD_FILE} was found under {parameters_root_directory}")\n', '    pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__negation_dropped__3', 'a `not` of the line `if not file_name.endswith(SUFFIXES_OF_THE_FILES_THAT_ARE_FETCHED):` is dropped',
        FETCH_TOOL_FILE, '      if not file_name.endswith(SUFFIXES_OF_THE_FILES_THAT_ARE_FETCHED):\n', '      if file_name.endswith(SUFFIXES_OF_THE_FILES_THAT_ARE_FETCHED):  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__boolean_or_becomes_and__1', 'the `or` number 1 of the line `if Path(file_name).name != file_name or file_name.startswith("."):` becomes `and`',
        FETCH_TOOL_FILE, '      if Path(file_name).name != file_name or file_name.startswith("."):\n', '      if Path(file_name).name != file_name and file_name.startswith("."):  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__comparison_not_equals_becomes_equals__1', 'the comparison `!=` of the line `if Path(file_name).name != file_name or file_name.startswith("."):` becomes `==`',
        FETCH_TOOL_FILE, '      if Path(file_name).name != file_name or file_name.startswith("."):\n', '      if Path(file_name).name == file_name or file_name.startswith("."):  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__refusal_dropped__4', 'the refusal `raise FetchRefused(f"{directory.name}: the record names \'{file_name}\', which is not a plain file name")` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '        raise FetchRefused(f"{directory.name}: the record names \'{file_name}\', which is not a plain file name")\n', '        pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__negation_dropped__4', 'a `not` of the line `if not re.fullmatch(r"[0-9a-f]{64}", str(recorded_hash)):` is dropped',
        FETCH_TOOL_FILE, '      if not re.fullmatch(r"[0-9a-f]{64}", str(recorded_hash)):\n', '      if re.fullmatch(r"[0-9a-f]{64}", str(recorded_hash)):  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__refusal_dropped__5', 'the refusal `raise FetchRefused(f"{directory.name}: the record gives \'{recorded_hash}\' for {file_name}, which is not a SHA-` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '        raise FetchRefused(f"{directory.name}: the record gives \'{recorded_hash}\' for {file_name}, which is not a SHA-256 in lower case hexadecimal")\n', '        pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__boolean_or_becomes_and__2', 'the `or` number 1 of the line `if file_name not in sizes_by_file_name or not isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_` becomes `and`',
        FETCH_TOOL_FILE, '      if file_name not in sizes_by_file_name or not isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_name[file_name] <= 0:\n', '      if file_name not in sizes_by_file_name and not isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_name[file_name] <= 0:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__boolean_or_becomes_and__3', 'the `or` number 2 of the line `if file_name not in sizes_by_file_name or not isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_` becomes `and`',
        FETCH_TOOL_FILE, '      if file_name not in sizes_by_file_name or not isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_name[file_name] <= 0:\n', '      if file_name not in sizes_by_file_name or not isinstance(sizes_by_file_name[file_name], int) and sizes_by_file_name[file_name] <= 0:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__comparison_not_in_becomes_in__2', 'the comparison `not in` of the line `if file_name not in sizes_by_file_name or not isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_` becomes `in`',
        FETCH_TOOL_FILE, '      if file_name not in sizes_by_file_name or not isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_name[file_name] <= 0:\n', '      if file_name in sizes_by_file_name or not isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_name[file_name] <= 0:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__negation_dropped__5', 'a `not` of the line `if file_name not in sizes_by_file_name or not isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_` is dropped',
        FETCH_TOOL_FILE, '      if file_name not in sizes_by_file_name or not isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_name[file_name] <= 0:\n', '      if file_name not in sizes_by_file_name or isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_name[file_name] <= 0:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__comparison_less_or_equal_becomes_less_than__1', 'the comparison `<=` of the line `if file_name not in sizes_by_file_name or not isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_` becomes `<`',
        FETCH_TOOL_FILE, '      if file_name not in sizes_by_file_name or not isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_name[file_name] <= 0:\n', '      if file_name not in sizes_by_file_name or not isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_name[file_name] < 0:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__refusal_dropped__6', 'the refusal `raise FetchRefused(f"{directory.name}: the record gives no usable size for {file_name}")` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '        raise FetchRefused(f"{directory.name}: the record gives no usable size for {file_name}")\n', '        pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__boolean_and_becomes_or__2', 'the `and` number 1 of the line `if file_name in content_by_asset_name and content_by_asset_name[file_name] != content_of_this_name:` becomes `or`',
        FETCH_TOOL_FILE, '      if file_name in content_by_asset_name and content_by_asset_name[file_name] != content_of_this_name:\n', '      if file_name in content_by_asset_name or content_by_asset_name[file_name] != content_of_this_name:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__comparison_in_becomes_not_in__2', 'the comparison `in` of the line `if file_name in content_by_asset_name and content_by_asset_name[file_name] != content_of_this_name:` becomes `not in`',
        FETCH_TOOL_FILE, '      if file_name in content_by_asset_name and content_by_asset_name[file_name] != content_of_this_name:\n', '      if file_name not in content_by_asset_name and content_by_asset_name[file_name] != content_of_this_name:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__comparison_not_equals_becomes_equals__2', 'the comparison `!=` of the line `if file_name in content_by_asset_name and content_by_asset_name[file_name] != content_of_this_name:` becomes `==`',
        FETCH_TOOL_FILE, '      if file_name in content_by_asset_name and content_by_asset_name[file_name] != content_of_this_name:\n', '      if file_name in content_by_asset_name and content_by_asset_name[file_name] == content_of_this_name:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__refusal_dropped__7', 'the refusal `raise FetchRefused(f"two records name {file_name} with different content: an asset has one name, so this canno` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '        raise FetchRefused(f"two records name {file_name} with different content: an asset has one name, so this cannot be published")\n', '        pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_read_the_proving_files_that_the_records_name__state_update_dropped__1', 'the update of state `entries.append(ProvingFileNamedByARecord(directory.name, file_name, int(sizes_by_file_name[file_name]), record` is not made',
        FETCH_TOOL_FILE, '      entries.append(ProvingFileNamedByARecord(directory.name, file_name, int(sizes_by_file_name[file_name]), recorded_hash, directory / file_name))\n', '      pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_find_out_the_state_of_one_proving_file__negation_dropped__1', 'a `not` of the line `if not entry.path_in_the_parameters_root_directory.is_file():` is dropped',
        FETCH_TOOL_FILE, '  if not entry.path_in_the_parameters_root_directory.is_file():\n', '  if entry.path_in_the_parameters_root_directory.is_file():  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_find_out_the_state_of_one_proving_file__comparison_not_equals_becomes_equals__1', 'the comparison `!=` of the line `if entry.path_in_the_parameters_root_directory.stat().st_size != entry.recorded_size_in_bytes:` becomes `==`',
        FETCH_TOOL_FILE, '  if entry.path_in_the_parameters_root_directory.stat().st_size != entry.recorded_size_in_bytes:\n', '  if entry.path_in_the_parameters_root_directory.stat().st_size == entry.recorded_size_in_bytes:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_find_out_the_state_of_one_proving_file__comparison_not_equals_becomes_equals__2', 'the comparison `!=` of the line `if sha256_hexadecimal_of_a_file_read_in_pieces(entry.path_in_the_parameters_root_directory) != entry.recorded_` becomes `==`',
        FETCH_TOOL_FILE, '  if sha256_hexadecimal_of_a_file_read_in_pieces(entry.path_in_the_parameters_root_directory) != entry.recorded_sha256_hexadecimal:\n', '  if sha256_hexadecimal_of_a_file_read_in_pieces(entry.path_in_the_parameters_root_directory) == entry.recorded_sha256_hexadecimal:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_make_the_url_of_one_asset_or_refuse__comparison_in_becomes_not_in__1', 'the comparison `in` of the line `host_is_this_computer = parsed.hostname in ("127.0.0.1", "localhost")` becomes `not in`',
        FETCH_TOOL_FILE, '  host_is_this_computer = parsed.hostname in ("127.0.0.1", "localhost")\n', '  host_is_this_computer = parsed.hostname not in ("127.0.0.1", "localhost")  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_make_the_url_of_one_asset_or_refuse__comparison_equals_becomes_not_equals__1', 'the comparison `==` of the line `if parsed.scheme == "https":` becomes `!=`',
        FETCH_TOOL_FILE, '  if parsed.scheme == "https":\n', '  if parsed.scheme != "https":  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_make_the_url_of_one_asset_or_refuse__boolean_and_becomes_or__1', 'the `and` number 1 of the line `elif parsed.scheme == "http" and host_is_this_computer and allow_an_insecure_test_server:` becomes `or`',
        FETCH_TOOL_FILE, '  elif parsed.scheme == "http" and host_is_this_computer and allow_an_insecure_test_server:\n', '  elif parsed.scheme == "http" or host_is_this_computer and allow_an_insecure_test_server:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_make_the_url_of_one_asset_or_refuse__boolean_and_becomes_or__2', 'the `and` number 2 of the line `elif parsed.scheme == "http" and host_is_this_computer and allow_an_insecure_test_server:` becomes `or`',
        FETCH_TOOL_FILE, '  elif parsed.scheme == "http" and host_is_this_computer and allow_an_insecure_test_server:\n', '  elif parsed.scheme == "http" and host_is_this_computer or allow_an_insecure_test_server:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_make_the_url_of_one_asset_or_refuse__comparison_equals_becomes_not_equals__2', 'the comparison `==` of the line `elif parsed.scheme == "http" and host_is_this_computer and allow_an_insecure_test_server:` becomes `!=`',
        FETCH_TOOL_FILE, '  elif parsed.scheme == "http" and host_is_this_computer and allow_an_insecure_test_server:\n', '  elif parsed.scheme != "http" and host_is_this_computer and allow_an_insecure_test_server:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_make_the_url_of_one_asset_or_refuse__refusal_dropped__1', 'the refusal `raise FetchRefused(f"the base URL \'{base_url}\' is refused: it must be https (http is accepted only for 127.0.0` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '    raise FetchRefused(f"the base URL \'{base_url}\' is refused: it must be https (http is accepted only for 127.0.0.1 or localhost together with --allow-an-insecure-test-server)")\n', '    pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_make_the_url_of_one_asset_or_refuse__boolean_or_becomes_and__1', 'the `or` number 1 of the line `if parsed.username or parsed.password:` becomes `and`',
        FETCH_TOOL_FILE, '  if parsed.username or parsed.password:\n', '  if parsed.username and parsed.password:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_make_the_url_of_one_asset_or_refuse__refusal_dropped__2', 'the refusal `raise FetchRefused("the base URL must not carry a user name or a password: no credential is ever sent")` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '    raise FetchRefused("the base URL must not carry a user name or a password: no credential is ever sent")\n', '    pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_fetch_one_proving_file_and_install_it_only_if_it_equals_its_record__refusal_dropped__1', 'the refusal `raise FetchRefused(f"{entry.file_name}: {entry.recorded_size_in_bytes} bytes are needed and only {free_bytes} ` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '    raise FetchRefused(f"{entry.file_name}: {entry.recorded_size_in_bytes} bytes are needed and only {free_bytes} are free in {target_path.parent}")\n', '    pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_fetch_one_proving_file_and_install_it_only_if_it_equals_its_record__negation_dropped__1', 'a `not` of the line `if not piece:` is dropped',
        FETCH_TOOL_FILE, '        if not piece:\n', '        if piece:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_fetch_one_proving_file_and_install_it_only_if_it_equals_its_record__comparison_greater_than_becomes_greater_or_equal__1', 'the comparison `>` of the line `if received_bytes > entry.recorded_size_in_bytes:` becomes `>=`',
        FETCH_TOOL_FILE, '        if received_bytes > entry.recorded_size_in_bytes:\n', '        if received_bytes >= entry.recorded_size_in_bytes:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_fetch_one_proving_file_and_install_it_only_if_it_equals_its_record__refusal_dropped__2', 'the refusal `raise FetchRefused(f"{entry.file_name}: more than the recorded {entry.recorded_size_in_bytes} bytes arrived fr` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '          raise FetchRefused(f"{entry.file_name}: more than the recorded {entry.recorded_size_in_bytes} bytes arrived from {url}; nothing was installed")\n', '          pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_fetch_one_proving_file_and_install_it_only_if_it_equals_its_record__state_update_dropped__1', 'the update of state `digest.update(piece)` is not made',
        FETCH_TOOL_FILE, '        digest.update(piece)\n', '        pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_fetch_one_proving_file_and_install_it_only_if_it_equals_its_record__comparison_greater_or_equal_becomes_greater_than__1', 'the comparison `>=` of the line `if percentage_received >= next_percentage_to_report:  # one line for each quarter, even when one piece crosses` becomes `>`',
        FETCH_TOOL_FILE, '        if percentage_received >= next_percentage_to_report:  # one line for each quarter, even when one piece crosses two of them\n', '        if percentage_received > next_percentage_to_report:  # one line for each quarter, even when one piece crosses two of them  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_fetch_one_proving_file_and_install_it_only_if_it_equals_its_record__comparison_not_equals_becomes_equals__1', 'the comparison `!=` of the line `if received_bytes != entry.recorded_size_in_bytes:` becomes `==`',
        FETCH_TOOL_FILE, '    if received_bytes != entry.recorded_size_in_bytes:\n', '    if received_bytes == entry.recorded_size_in_bytes:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_fetch_one_proving_file_and_install_it_only_if_it_equals_its_record__refusal_dropped__3', 'the refusal `raise FetchRefused(f"{entry.file_name}: {received_bytes} bytes arrived from {url}, the record says {entry.reco` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '      raise FetchRefused(f"{entry.file_name}: {received_bytes} bytes arrived from {url}, the record says {entry.recorded_size_in_bytes}; nothing was installed")\n', '      pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_fetch_one_proving_file_and_install_it_only_if_it_equals_its_record__comparison_not_equals_becomes_equals__2', 'the comparison `!=` of the line `if digest.hexdigest() != entry.recorded_sha256_hexadecimal:` becomes `==`',
        FETCH_TOOL_FILE, '    if digest.hexdigest() != entry.recorded_sha256_hexadecimal:\n', '    if digest.hexdigest() == entry.recorded_sha256_hexadecimal:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_fetch_one_proving_file_and_install_it_only_if_it_equals_its_record__refusal_dropped__4', 'the refusal `raise FetchRefused(f"{entry.file_name}: the SHA-256 of what arrived from {url} is {digest.hexdigest()}, the re` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '      raise FetchRefused(f"{entry.file_name}: the SHA-256 of what arrived from {url} is {digest.hexdigest()}, the record says {entry.recorded_sha256_hexadecimal}; nothing was installed")\n', '      pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_prepare_the_directory_of_assets_for_upload__boolean_and_becomes_or__1', 'the `and` number 1 of the line `if destination_directory.exists() and any(destination_directory.iterdir()):` becomes `or`',
        FETCH_TOOL_FILE, '  if destination_directory.exists() and any(destination_directory.iterdir()):\n', '  if destination_directory.exists() or any(destination_directory.iterdir()):  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_prepare_the_directory_of_assets_for_upload__refusal_dropped__1', 'the refusal `raise FetchRefused(f"{destination_directory} exists and is not empty: this tool writes only into an empty or n` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '    raise FetchRefused(f"{destination_directory} exists and is not empty: this tool writes only into an empty or new directory")\n', '    pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_prepare_the_directory_of_assets_for_upload__comparison_equals_becomes_not_equals__1', 'the comparison `==` of the line `if resolved_destination == entry.path_in_the_parameters_root_directory.parent.resolve():` becomes `!=`',
        FETCH_TOOL_FILE, '    if resolved_destination == entry.path_in_the_parameters_root_directory.parent.resolve():\n', '    if resolved_destination != entry.path_in_the_parameters_root_directory.parent.resolve():  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_prepare_the_directory_of_assets_for_upload__comparison_not_equals_becomes_equals__1', 'the comparison `!=` of the line `missing_or_wrong = [name + " (" + state + ")" for name, state in sorted(state_by_file_name.items()) if state !` becomes `==`',
        FETCH_TOOL_FILE, '  missing_or_wrong = [name + " (" + state + ")" for name, state in sorted(state_by_file_name.items()) if state != STATE_OF_A_FILE_THAT_IS_THERE_AND_EQUALS_ITS_RECORD]\n', '  missing_or_wrong = [name + " (" + state + ")" for name, state in sorted(state_by_file_name.items()) if state == STATE_OF_A_FILE_THAT_IS_THERE_AND_EQUALS_ITS_RECORD]  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_prepare_the_directory_of_assets_for_upload__refusal_dropped__3', 'the refusal `raise FetchRefused("these files are not present and equal to their record, so there is nothing right to upload` is not made (the check before it decides nothing)',
        FETCH_TOOL_FILE, '    raise FetchRefused("these files are not present and equal to their record, so there is nothing right to upload: " + ", ".join(missing_or_wrong))\n', '    pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_prepare_the_directory_of_assets_for_upload__comparison_equals_becomes_not_equals__2', 'the comparison `==` of the line `entry = next(entry for entry in entries if entry.file_name == asset_name)` becomes `!=`',
        FETCH_TOOL_FILE, '    entry = next(entry for entry in entries if entry.file_name == asset_name)\n', '    entry = next(entry for entry in entries if entry.file_name != asset_name)  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_prepare_the_directory_of_assets_for_upload__state_update_dropped__1', 'the update of state `checksum_lines.append(f"{entry.recorded_sha256_hexadecimal}  {asset_name}")` is not made',
        FETCH_TOOL_FILE, '    checksum_lines.append(f"{entry.recorded_sha256_hexadecimal}  {asset_name}")\n', '    pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_prepare_the_directory_of_assets_for_upload__state_update_dropped__2', 'the update of state `written_names.append(asset_name)` is not made',
        FETCH_TOOL_FILE, '    written_names.append(asset_name)\n', '    pass  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_main__boolean_or_becomes_and__1', 'the `or` number 1 of the line `entries = read_the_proving_files_that_the_records_name(Path(parsed.parameters_directory), parsed.only or None)` becomes `and`',
        FETCH_TOOL_FILE, '    entries = read_the_proving_files_that_the_records_name(Path(parsed.parameters_directory), parsed.only or None)\n', '    entries = read_the_proving_files_that_the_records_name(Path(parsed.parameters_directory), parsed.only and None)  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_main__negation_dropped__1', 'a `not` of the line `if not parsed.check:` is dropped',
        FETCH_TOOL_FILE, '    if not parsed.check:\n', '    if parsed.check:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_main__comparison_in_becomes_not_in__1', 'the comparison `in` of the line `if state in (STATE_OF_A_FILE_WITH_THE_WRONG_SIZE, STATE_OF_A_FILE_WITH_THE_WRONG_CONTENT):` becomes `not in`',
        FETCH_TOOL_FILE, '      if state in (STATE_OF_A_FILE_WITH_THE_WRONG_SIZE, STATE_OF_A_FILE_WITH_THE_WRONG_CONTENT):\n', '      if state not in (STATE_OF_A_FILE_WITH_THE_WRONG_SIZE, STATE_OF_A_FILE_WITH_THE_WRONG_CONTENT):  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_main__comparison_equals_becomes_not_equals__1', 'the comparison `==` of the line `if state == STATE_OF_A_FILE_THAT_IS_THERE_AND_EQUALS_ITS_RECORD:` becomes `!=`',
        FETCH_TOOL_FILE, '      if state == STATE_OF_A_FILE_THAT_IS_THERE_AND_EQUALS_ITS_RECORD:\n', '      if state != STATE_OF_A_FILE_THAT_IS_THERE_AND_EQUALS_ITS_RECORD:  # MUTATION\n', 4),
  plant('c8_6_fetch_tool_module_level__comparison_equals_becomes_not_equals__1', 'the comparison `==` of the line `if __name__ == "__main__":` becomes `!=`',
        FETCH_TOOL_FILE, 'if __name__ == "__main__":\n', 'if __name__ != "__main__":  # MUTATION\n', 4),
]
