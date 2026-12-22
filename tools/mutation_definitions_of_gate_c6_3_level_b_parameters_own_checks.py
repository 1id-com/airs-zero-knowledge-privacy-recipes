"""The planted defects of gate C6.3 IN THE GATE ITSELF (the Level B parameters gate), as data for tools/mutation_checks_of_the_phase_6_gates.py (entries c6_3_gate_checks_1_to_4, c6_3_gate_check_5 and
c6_3_gate_check_6). Gate C6.3 judges files and facts, not library code, so what is broken here is THE ORACLE: the facts that the gate types by hand, the comparisons that judge a record, a
verification key, the ignore rules, the release manifest and a provenance page, and the places where the gate plants its own damage (a planted damage that is not planted makes the control meaningless).
This entry was OWED since milestone 5 (STATUS: "OWED mutation meta-test for gate C6.3"); it is written at the first change of tools/ after that, as STATUS said it would be.

How the three entries are cut (a run stops at the first check that fails, and the cost of a run is the cost of the checks that come before the failing one):
  c6_3_gate_checks_1_to_4  checks 1 to 4 only: files read, comparisons made, one run of the release tool; about 7 s of the gate per planted defect;
  c6_3_gate_check_5        the defects that only check 5 can see: the number of lines that the parameter tool must print; checks 1 to 4 and then the tool's real runs (about 2 minutes for the RSA set,
                           about 5 more for the P-256 set, which is recompiled);
  c6_3_gate_check_6        the defects that only check 6 can see: the planted damage that is not planted, and the names that the tool's failures must have (checks 1 to 5 first: about 8 minutes).
The checks 5 and 6 entries compile circuits, so their copies need a compile tree without links out of it (the machinery's exception for gate C4.0, DECISIONS F52) and a longer limit for a run.

Two kinds of defect are planted:
  TYPED FACT: a fact that the gate types by hand (a constraint count, a power of tau, an address, a hash, a name, a number of lines) is changed. The real file is the oracle, so the gate must fail
    in the first check that meets the fact: it shows that the typed fact is compared with the real thing and that the comparison can fail.
  CONTROL: a comparison, a requirement or a planted damage inside the gate is switched off or made to do nothing; the planted-damage control of the same check must see it (the control row that
    holds the damaged copy is named in the `what_real_defect_it_stands_for` text). The rows of the controls that were ADDED for this entry (marked "added 2026-12-19" in the gate) each isolate one
    comparison: before them, a comparison could be switched off and another comparison (or the redundancy of two) hid it.

Not planted, and why (so that nobody plants them again; the first reading of the gate found these):
  every `require_that(not problems, ...)` and `require_that(exit_code == 0, ...)` that judges the REAL files or the REAL records: they pass on the real data, so a copy in which one is switched off
    passes too; what shows that they CAN fail is the TYPED FACT defects above (each makes the real data wrong in the eyes of the gate) and the damaged copies of the controls;
  `require_that(<damaged result is reported>, "control: ...")` themselves: the judge of the controls cannot be tested by a control (a copy in which it is switched off would need a comparison that is
    broken at the same time, and that one defect is a different planted defect: each comparison is switched off alone above and the control must fail);
  the comparison of the main source of a record with the typed main source: four independent comparisons see a changed main source (this one, the comparison with the build list, the loop over the
    required recorded paths, and the hash of the main source file), so switching off one of them cannot be seen, and each of the other three is planted;
  the loop over `paths_that_git_must_hide` in the ignore rules: it can only differ from the count of the expected rule (exactly once) when the rule is present once and does not hide the path that it is
    typed for; the rule is a typed constant that hides those paths, so the loop cannot fail without the count failing first;
  the phrase checks, the hash checks and the address check of a provenance page, and the P-256 phrases: each is a case of what the equality with the rendering of the record already says (a page that
    contains a phrase and a hash that the rendering has is equal to the rendering); the equality is planted (a page with a line more than the rendering, which no phrase check reads);
  the comparison of the BLAKE2b-512 of the Hermez file with the one typed in this gate and the one with the snarkjs README: planted TOGETHER (switched off alone, the other still sees the damaged
    value, and the two typed values must equal each other: check 1 requires it before);
  `git check-ignore` of the real paths: reached only in a tree that is a git work tree, and the copy that a mutation run makes is not (the gate says so in its evidence: `git_was_asked_as_well`);
  the second and third damaged copies of check 6: each is planted below with its own no-op damage.
"""
from __future__ import annotations

from typing import List, Tuple

CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT = 1
CHECK_2_THE_INSTALLED_FILES_AND_THE_VERIFICATION_KEYS = 2
CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL = 3
CHECK_4_THE_PROVENANCE_PAGES = 4
CHECK_5_THE_PARAMETER_TOOL_PASSES_FOR_BOTH_SETS = 5
CHECK_6_THE_PARAMETER_TOOL_HAS_TEETH_ON_COPIES_OF_THE_RSA_SET = 6

# (name, what real defect it stands for, old text that appears once, new text, the check that must fail first, further (old text, new text) pairs applied after the first one)
MutationDefinitionOfTheGate = Tuple[str, str, str, str, int, Tuple[Tuple[str, str], ...]]


def planted(name: str, what_real_defect_it_stands_for: str, old_text: str, new_text: str, check_number: int,
            further_replacements_in_the_same_file: Tuple[Tuple[str, str], ...] = ()) -> MutationDefinitionOfTheGate:
  return (name, what_real_defect_it_stands_for, old_text, new_text, check_number, further_replacements_in_the_same_file)


DEFINITIONS_OF_THE_CHECKS_1_TO_4_OF_GATE_C6_3: List[MutationDefinitionOfTheGate] = [
  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ TYPED FACTS (check 1)
  planted("c6_3_gate_the_typed_constraint_count_of_the_rsa_set_is_one_too_high", "the gate types a constraint count that is not the one of the circuit: the real record is judged wrong",
          '"constraint_count": 194072,', '"constraint_count": 194073,', CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_typed_constraint_count_of_the_p256_set_is_one_too_high", "the same for the P-256 circuit",
          '"constraint_count": 1980454,', '"constraint_count": 1980455,', CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_typed_power_of_tau_of_the_rsa_set_is_one_too_low", "the gate types another powers of tau file for the RSA set than the one that its key was made from",
          '"powers_of_tau_power": 18,', '"powers_of_tau_power": 17,', CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_typed_power_of_tau_of_the_p256_set_is_one_too_low", "the same for the P-256 set",
          '"powers_of_tau_power": 21,', '"powers_of_tau_power": 20,', CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_typed_download_address_of_the_rsa_powers_of_tau_file_names_another_power", "the gate types the address of another file of the PSE ceremony",
          '"powers_of_tau_source_url": "https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_18.ptau",',
          '"powers_of_tau_source_url": "https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_17.ptau",', CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_typed_download_address_of_the_hermez_file_names_another_power", "the gate types the address of another Hermez file",
          '"powers_of_tau_source_url": "https://storage.googleapis.com/zkevm/ptau/powersOfTau28_hez_final_21.ptau",',
          '"powers_of_tau_source_url": "https://storage.googleapis.com/zkevm/ptau/powersOfTau28_hez_final_20.ptau",', CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_rsa_set_is_typed_as_made_from_a_hermez_file", "the gate expects the Hermez file, with its published hash, for the set that was made from a PSE file",
          '"is_a_hermez_final_file": False,', '"is_a_hermez_final_file": True,', CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_rsa_set_is_typed_as_one_whose_routine_run_skips_zkey_verify", "the gate expects the P-256 exception (a skipped zkey verify) of the RSA set",
          '"routine_verification_skips_zkey_verify": False,', '"routine_verification_skips_zkey_verify": True,', CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_p256_set_is_typed_as_one_whose_routine_run_does_not_skip_zkey_verify", "the gate does not expect the P-256 exception, which the record and the tool state",
          '"routine_verification_skips_zkey_verify": True,', '"routine_verification_skips_zkey_verify": False,', CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_typed_number_of_public_signals_is_eight", "the gate types 8 public signals; the circuits and the keys have 9",
          "EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER = 9", "EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER = 8", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_typed_circom_flags_have_another_optimisation_level", "the gate types other flags than the ones that the circuits are compiled with",
          'EXPECTED_CIRCOM_FLAGS = ["--O2", "-l", "circuits/level_b"]', 'EXPECTED_CIRCOM_FLAGS = ["--O1", "-l", "circuits/level_b"]', CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_typed_blake2b_of_the_hermez_file_is_not_the_one_of_the_readme", "the gate types a BLAKE2b-512 that is not the one that the snarkjs README lists (one of the two oracles is wrong)",
          '"9aef0573cef4ded9c4a75f148709056bf989f80dad96876aadeb6f1c6d062391f07a394a9e756d16f7eb233198d5b69407cca44594c763ab4a5b67ae73254678")',
          '"0aef0573cef4ded9c4a75f148709056bf989f80dad96876aadeb6f1c6d062391f07a394a9e756d16f7eb233198d5b69407cca44594c763ab4a5b67ae73254678")', CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_a_typed_required_circuit_source_has_a_wrong_name", "the gate requires the hash of a circuit source file that does not exist: no record holds it",
          '"circuits/level_b/airs_level_b_p256_scoped_nickname.circom"', '"circuits/level_b/airs_level_b_p256_scoped_nicknamex.circom"', CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ CONTROLS of check 1 (the comparison of a record with the design)
  planted("c6_3_gate_the_comparison_of_a_record_with_a_typed_fact_never_reports", "`compare` never reports a difference: no row of the damaged copies can be seen by any comparison",
          "if found != wanted:", "if False:  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_constraint_count_of_a_record_is_not_compared", "a record with another constraint count is accepted (row: another constraint count)",
          'compare("constraint_count", record.get("constraint_count"), expected["constraint_count"])', "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_number_of_public_signals_of_a_record_is_not_compared", "a record with 8 public signals is accepted (row: 8 public signals instead of 9)",
          'compare("public inputs plus outputs", record.get("public_input_count", -1) + record.get("output_count", -1), EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER)',
          "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_format_name_of_a_record_is_not_compared", "a record of another format is accepted (row: another record format)",
          'compare("record_format", record.get("record_format"), "airs-zkpr-parameter-files-record-v1")', "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_circuit_name_of_a_record_is_not_compared", "a record of another circuit is accepted (row: another circuit name)",
          'compare("circuit_name", record.get("circuit_name"), expected["circuit_name"])', "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_parameters_directory_of_a_record_is_not_compared_with_the_typed_one", "a record that names another directory, in agreement with the build list, is accepted (row: another parameters directory in the record AND in the build list)",
          'compare("parameters_directory", record.get("parameters_directory"), expected["parameters_directory"])', "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_circom_flags_of_a_record_are_not_compared_with_the_typed_ones", "a record whose flags differ from the typed ones but agree with the build list is accepted (row: other circom flags in the record AND in the build list)",
          'compare("circom_flags", record.get("circom_flags"), EXPECTED_CIRCOM_FLAGS)', "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_development_only_warning_of_a_record_is_not_required", "a record that no longer says DEVELOPMENT ONLY, NOT A CEREMONY is accepted (row: the development-only warning removed)",
          'if not str(record.get("setup_kind", "")).startswith("DEVELOPMENT ONLY, NOT A CEREMONY"):', "if False:  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_form_of_the_constraint_file_hash_of_a_record_is_not_required", "a record whose constraint file hash is not a SHA-256 is accepted (row: a constraint file hash that is not a SHA-256)",
          'if re.fullmatch(r"[0-9a-f]{64}", str(record.get("r1cs_sha256", ""))) is None:', "if False:  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_power_of_tau_of_a_record_is_not_compared", "a record with another powers of tau power is accepted (row: another powers of tau power)",
          'compare("powers_of_tau.power", powers_of_tau.get("power"), expected["powers_of_tau_power"])', "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_download_address_of_a_record_is_not_compared", "a record with another download address of the powers of tau file is accepted (row: another powers of tau file)",
          'compare("powers_of_tau.source_url", powers_of_tau.get("source_url"), expected["powers_of_tau_source_url"])', "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_form_of_the_powers_of_tau_hash_of_a_record_is_not_required", "a record whose powers of tau hash is not a BLAKE2b-512 is accepted (row: a powers of tau hash that is not a BLAKE2b-512)",
          'if re.fullmatch(r"[0-9a-f]{128}", str(powers_of_tau.get("raw_blake2b_512", ""))) is None:', "if False:  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_kind_of_the_powers_of_tau_file_of_a_record_is_not_compared", "a P-256 record that says that its file is not a Hermez file is accepted (row: another kind of powers of tau file)",
          'compare("powers_of_tau_kind names a Hermez final file", kind_names_a_hermez_file, expected["is_a_hermez_final_file"])', "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_hermez_hash_of_a_record_is_compared_with_neither_the_typed_one_nor_the_readme", "a P-256 record with another BLAKE2b-512 of the Hermez file is accepted (row: another BLAKE2b-512 of the Hermez file); the two comparisons are switched off together because each alone is covered by the other",
          'compare("the BLAKE2b-512 of the Hermez file equals the one typed in this gate", powers_of_tau.get("raw_blake2b_512"), EXPECTED_BLAKE2B_512_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21)',
          "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT,
          (('compare("the BLAKE2b-512 of the Hermez file equals the one in the snarkjs README", powers_of_tau.get("raw_blake2b_512"), readme_hash_of_the_hermez_file)', "pass  # MUTATION"),)),
  planted("c6_3_gate_the_skip_of_zkey_verify_of_a_record_is_not_compared", "a P-256 record that says that its routine run does not skip zkey verify, and an RSA record that claims the exception, are accepted (rows: the routine zkey verification is no longer skipped; the RSA record claims the P-256 exception)",
          'compare("routine_verification_runs_zkey_verify is False (only for the P-256 set)", record.get("routine_verification_runs_zkey_verify") is False, expected["routine_verification_skips_zkey_verify"])',
          "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_p256_record_need_not_say_that_the_builders_zkey_verify_reported_ok", "a P-256 record that does not say that the builder's zkey verify reported ZKey Ok! is accepted (row: the record does not say that the builder's zkey verify reported ZKey Ok!)",
          'if record.get("zkey_verified_by") != "snarkjs zkey verify (reported ZKey Ok!)":', "if False:  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_p256_record_need_not_hold_the_wall_time_of_the_builders_zkey_verify", "a P-256 record without the measured time of the builder's zkey verify is accepted (row: the builder's measured time removed)",
          'if not (isinstance(record.get("zkey_verify_run_by_the_builder_wall_seconds"), (int, float)) and record["zkey_verify_run_by_the_builder_wall_seconds"] > 0):',
          "if False:  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_p256_record_need_not_hold_the_peak_memory_of_the_builders_zkey_verify", "a P-256 record without the measured peak memory of the builder's zkey verify is accepted (row: the builder's measured peak memory removed)",
          'if not (isinstance(record.get("zkey_verify_run_by_the_builder_peak_resident_memory_megabytes"), int) and record["zkey_verify_run_by_the_builder_peak_resident_memory_megabytes"] > 0):',
          "if False:  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_p256_record_need_not_give_a_reason_for_the_routine_skip", "a P-256 record without a reason for the routine skip of zkey verify is accepted (row: the reason for the routine skip removed)",
          'if not str(record.get("reason_the_routine_verification_skips_zkey_verify", "")).strip():', "if False:  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_rsa_record_may_hold_members_that_belong_to_the_p256_exception", "an RSA record that holds the reason or the measurements of the P-256 exception is accepted (row: the RSA record holds the reason that belongs to the P-256 exception)",
          "if forbidden_member in record:", "if False:  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_rsa_record_need_not_say_that_its_zkey_verify_reported_ok", "an RSA record that does not say that its zkey verify reported ZKey Ok! is accepted (row: the RSA record does not say that its zkey verify reported ZKey Ok!)",
          'compare("zkey_verified_by", record.get("zkey_verified_by"), "snarkjs zkey verify (reported ZKey Ok!)")', "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_source_of_the_build_list_entry_is_not_compared_with_the_record", "a build list that names another source than the record is accepted (row: the build list names another source)",
          '''compare("the build list entry's source", build_list_entry.get("source"), record.get("main_source"))''', "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_flags_of_the_build_list_entry_are_not_compared_with_the_record", "a build list with other circom flags than the record is accepted (row: the build list has other circom flags)",
          '''compare("the build list entry's circom_flags", build_list_entry.get("circom_flags"), record.get("circom_flags"))''', "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_directory_of_the_build_list_entry_is_not_compared_with_the_record", "a build list that names another parameters directory than the record is accepted (row: the build list names another parameters directory)",
          '''compare("the build list entry's parameters_directory", build_list_entry.get("parameters_directory"), record.get("parameters_directory"))''', "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_heavy_build_section_of_the_build_list_entry_is_not_compared", "a build list in which the RSA set has a heavy build section, or the P-256 set has none, is accepted (rows: the build list has a heavy parameters build section; the build list has no heavy parameters build section)",
          'compare("the build list entry has a heavy_parameters_build section (only P-256)", "heavy_parameters_build" in build_list_entry, expected["routine_verification_skips_zkey_verify"])',
          "pass  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_a_required_circuit_source_may_be_missing_from_the_record", "a record that no longer holds the hash of a circuit source file that the key was made from is accepted (row: a circuit source file that the record no longer holds)",
          "if path_that_must_be_recorded not in recorded_source_hashes:", "if False:  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_main_source_is_not_among_the_sources_that_a_record_must_hold", "a record that does not hold the hash of its own main source is accepted (row: the main source missing from the recorded source files)",
          "PATHS_OF_THE_CIRCUIT_SOURCE_FILES_THAT_EVERY_LEVEL_B_RECORD_MUST_HOLD + (str(record.get(\"main_source\")),)", "PATHS_OF_THE_CIRCUIT_SOURCE_FILES_THAT_EVERY_LEVEL_B_RECORD_MUST_HOLD", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_a_changed_circuit_source_file_is_not_noticed", "a circuit source file that changed since the key was made is accepted (row: a recorded source file with another hash)",
          "if current_sha256_of_a_source_file(path) != recorded_source_hashes[path]:", "if False:  # MUTATION", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),
  planted("c6_3_gate_the_main_source_file_is_not_among_the_sources_whose_hash_is_compared", "a main source file that changed since the key was made is accepted (row: the main source file recorded with another hash)",
          'or path == record.get("main_source")]', "or False]", CHECK_1_THE_RECORDS_SAY_WHAT_WAS_BUILT),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ check 2 (the verification keys and the installed files)
  planted("c6_3_gate_the_typed_protocol_of_a_verification_key_is_not_groth16", "the gate types another protocol than the one of the keys: the real verification keys are judged wrong",
          'if verification_key.get("protocol") != "groth16":', 'if verification_key.get("protocol") != "groth17":', CHECK_2_THE_INSTALLED_FILES_AND_THE_VERIFICATION_KEYS),
  planted("c6_3_gate_the_typed_curve_of_a_verification_key_is_not_bn128", "the gate types another curve than the one of the keys",
          'if verification_key.get("curve") != "bn128":', 'if verification_key.get("curve") != "bn129":', CHECK_2_THE_INSTALLED_FILES_AND_THE_VERIFICATION_KEYS),
  planted("c6_3_gate_the_typed_number_of_ic_points_is_one_too_many", "the gate types one point more than the keys have: the real verification keys are judged wrong",
          'if len(verification_key.get("IC", [])) != EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER + 1:', 'if len(verification_key.get("IC", [])) != EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER + 2:',
          CHECK_2_THE_INSTALLED_FILES_AND_THE_VERIFICATION_KEYS),
  planted("c6_3_gate_the_protocol_of_a_verification_key_is_not_required", "a verification key of another protocol is accepted (row: another protocol)",
          'if verification_key.get("protocol") != "groth16":', "if False:  # MUTATION", CHECK_2_THE_INSTALLED_FILES_AND_THE_VERIFICATION_KEYS),
  planted("c6_3_gate_the_curve_of_a_verification_key_is_not_required", "a verification key of another curve is accepted (row: another curve)",
          'if verification_key.get("curve") != "bn128":', "if False:  # MUTATION", CHECK_2_THE_INSTALLED_FILES_AND_THE_VERIFICATION_KEYS),
  planted("c6_3_gate_the_number_of_public_signals_of_a_verification_key_is_not_required", "a verification key for 8 public signals is accepted (row: 8 public signals)",
          'if verification_key.get("nPublic") != EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER:', "if False:  # MUTATION", CHECK_2_THE_INSTALLED_FILES_AND_THE_VERIFICATION_KEYS),
  planted("c6_3_gate_the_number_of_ic_points_of_a_verification_key_is_not_required", "a verification key with one point too many or too few is accepted (rows: one IC point too many; one IC point too few)",
          'if len(verification_key.get("IC", [])) != EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER + 1:', "if False:  # MUTATION", CHECK_2_THE_INSTALLED_FILES_AND_THE_VERIFICATION_KEYS),
  planted("c6_3_gate_a_verification_key_with_too_many_ic_points_is_accepted", "the comparison of the number of points is a `<` and not a `!=`: a key with one point too many is accepted (row: one IC point too many)",
          'if len(verification_key.get("IC", [])) != EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER + 1:', 'if len(verification_key.get("IC", [])) < EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER + 1:',
          CHECK_2_THE_INSTALLED_FILES_AND_THE_VERIFICATION_KEYS),
  planted("c6_3_gate_a_verification_key_with_too_few_ic_points_is_accepted", "the comparison of the number of points is a `>` and not a `!=`: a key with one point too few is accepted (row: one IC point too few)",
          'if len(verification_key.get("IC", [])) != EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER + 1:', 'if len(verification_key.get("IC", [])) > EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER + 1:',
          CHECK_2_THE_INSTALLED_FILES_AND_THE_VERIFICATION_KEYS),
  planted("c6_3_gate_the_installed_proving_key_is_looked_for_by_another_extension", "the gate lists the proving keys of a record by another extension: the real record is judged to list no proving key",
          '''if name.endswith(".zkey")) == [f"{expected['circuit_name']}.zkey"]''', '''if name.endswith(".zkeyx")) == [f"{expected['circuit_name']}.zkey"]''', CHECK_2_THE_INSTALLED_FILES_AND_THE_VERIFICATION_KEYS),
  planted("c6_3_gate_the_installed_verification_key_is_looked_for_by_another_name", "the gate requires the record to list a verification key file of another name",
          'and "verification_key.json" in names_of_the_installed_files,', 'and "verification_key.jsonx" in names_of_the_installed_files,', CHECK_2_THE_INSTALLED_FILES_AND_THE_VERIFICATION_KEYS),
  planted("c6_3_gate_the_size_of_an_installed_file_must_differ_from_the_record", "the comparison of the size of an installed file is turned over: every real file is judged to have the wrong size",
          'require_that(path.stat().st_size == record["installed_file_bytes"][file_name],', 'require_that(path.stat().st_size != record["installed_file_bytes"][file_name],', CHECK_2_THE_INSTALLED_FILES_AND_THE_VERIFICATION_KEYS),
  planted("c6_3_gate_the_hash_of_an_installed_file_must_differ_from_the_record", "the comparison of the SHA-256 of an installed file is turned over: every real file is judged to have the wrong hash",
          'require_that(actual_hash == record["installed_files_sha256"][file_name],', 'require_that(actual_hash != record["installed_files_sha256"][file_name],', CHECK_2_THE_INSTALLED_FILES_AND_THE_VERIFICATION_KEYS),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ TYPED FACTS and CONTROLS of check 3 (git, the release manifest, the release tool)
  planted("c6_3_gate_the_typed_ignore_rule_of_the_proving_keys_is_not_the_one_of_the_tree", "the gate types another rule than the one that .gitignore holds: the real .gitignore is judged not to have it",
          'EXPECTED_GIT_IGNORE_RULE_FOR_THE_LEVEL_B_PROVING_KEYS = "/parameters/r1-level-b-*/*.zkey"', 'EXPECTED_GIT_IGNORE_RULE_FOR_THE_LEVEL_B_PROVING_KEYS = "/parameters/r1-level-b-*/*.zkeyx"',
          CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  planted("c6_3_gate_the_typed_ignore_rule_of_the_witness_calculator_is_not_the_one_of_the_tree", "the gate types another rule than the one that .gitignore holds for the P-256 witness calculator",
          'EXPECTED_GIT_IGNORE_RULE_FOR_THE_P256_WITNESS_CALCULATOR = "/parameters/r1-level-b-p256-hardware-key/*.wasm"',
          'EXPECTED_GIT_IGNORE_RULE_FOR_THE_P256_WITNESS_CALCULATOR = "/parameters/r1-level-b-p256-hardware-key/*.wasmx"', CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  planted("c6_3_gate_the_typed_exit_status_of_a_refused_parameter_file_is_four", "the gate expects exit status 4 where the release tool answers 5 for a parameter file that differs from its record",
          'require_that(exit_code == 5 and f"parameters/', 'require_that(exit_code == 4 and f"parameters/', CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  planted("c6_3_gate_the_typed_words_of_the_refusal_are_not_the_ones_of_the_release_tool", "the gate expects other words in the refusal than the ones that the release tool prints",
          'and "PARAMETER FILE REFUSED" in output,', 'and "PARAMETER FILE REFUSEDX" in output,', CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  planted("c6_3_gate_the_typed_exit_status_of_an_unchanged_release_is_one", "the gate expects the release tool to fail on the real, unchanged parameter files",
          'require_that(exit_code == 0, "the release tool refused the real, unchanged parameter files", output[-600:])', 'require_that(exit_code == 1, "the release tool refused the real, unchanged parameter files", output[-600:])',
          CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  planted("c6_3_gate_the_manifest_of_the_release_run_names_another_directory", "the manifest that the gate gives the release tool takes another directory than the parameters: nothing of the real files is carried",
          '{"include": ["parameters/**"], "exclude": ["**/*.zkey"],', '{"include": ["parametersx/**"], "exclude": ["**/*.zkey"],', CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  planted("c6_3_gate_the_damage_of_the_verification_key_that_the_release_tool_must_refuse_is_not_made", "the planted damage (one byte more in a verification key) is not planted: the release is not refused and the gate must notice",
          'verification_key_path.write_bytes(verification_key_path.read_bytes() + b" ")', 'verification_key_path.write_bytes(verification_key_path.read_bytes() + b"")', CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  planted("c6_3_gate_the_witness_calculator_of_the_p256_set_is_not_told_from_the_other_files", "the sorting of the P-256 witness calculator by extension goes wrong: it is counted among the files that the release must take",
          '''elif file_name.endswith(".wasm") and expected["parameters_directory"]''', '''elif file_name.endswith(".wasmx") and expected["parameters_directory"]''', CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  planted("c6_3_gate_the_typed_number_of_proving_keys_is_three", "the gate types 3 proving keys; there are 2 (one for each Level B set)",
          "require_that(len(zkey_paths) == 2 and len(p256_wasm_paths) == 1,", "require_that(len(zkey_paths) == 3 and len(p256_wasm_paths) == 1,", CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  # first calibration run (2026-12-19) of the mutation that switched this whole condition off: it was caught only by an IndexError of the row that has NO such rule (the else branch indexes the first match), which says
  # nothing about the row with the rule TWICE; this mutation keeps the "no match" branch and drops only the "more than one match" case, so the row with the rule twice must be the one that fails. (The case "rule
  # missing" is not planted on its own: it is reported a second time by the loop below that finds the paths that git must hide, so a mutation of the first report alone cannot survive and proves nothing.)
  planted("c6_3_gate_an_ignore_rule_that_appears_twice_is_not_reported", "a .gitignore with the proving key rule twice is accepted (row: a .gitignore with the proving key rule twice)",
          "if len(matching_lines) != 1:", "if len(matching_lines) == 0:  # MUTATION", CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  planted("c6_3_gate_an_ignore_rule_that_hides_a_file_that_must_stay_in_git_is_not_reported", "a .gitignore that adds a rule hiding the records, keys and pages of every R1 set, or the verification keys of the Level B sets, is accepted (rows: a .gitignore that keeps the two expected rules and adds one ...)",
          "if any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns_of_all_the_anchored_rules_about_level_b_paths):", "if False:  # MUTATION", CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  planted("c6_3_gate_the_rules_about_every_r1_set_are_not_collected_for_the_test_of_what_git_hides", "a broad rule `/parameters/r1-*/*` is not counted among the rules that could hide a file that must stay in git (row: a .gitignore that keeps the two expected rules and adds one that hides the records, keys and pages of every R1 set)",
          'startswith("/parameters/r1-") and "level-b" not in line]', 'startswith("/parameters/r1-") and False]', CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  planted("c6_3_gate_the_rules_about_level_b_paths_are_not_collected_for_the_test_of_what_git_hides", "a rule about the Level B paths that hides a verification key is not counted among the rules that could hide a file that must stay in git (row: ... adds one that hides the verification keys of the Level B sets)",
          'startswith("/parameters/") and "level-b" in line]', 'startswith("/parameters/") and False]', CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  planted("c6_3_gate_a_release_manifest_that_does_not_leave_a_proving_key_out_is_not_reported", "a release manifest that would publish a proving key (1.4 GB) is accepted (rows: a release manifest that does not leave the proving keys out; ... the P-256 witness calculator out)",
          "if not any(expression.match(path) for expression in exclude_expressions):", "if False:  # MUTATION", CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  planted("c6_3_gate_a_release_manifest_that_does_not_take_a_parameter_file_is_not_reported", "a release manifest that takes no parameter files, or leaves out a verification key, is accepted (rows: a release manifest that takes no parameter files; ... takes the parameter files and also leaves the verification keys out)",
          "if not any(expression.match(path) for expression in include_expressions) or any(expression.match(path) for expression in exclude_expressions):", "if False:  # MUTATION", CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),
  planted("c6_3_gate_a_release_manifest_that_leaves_a_file_out_that_it_must_take_is_not_reported", "a release manifest that takes the parameter files but leaves the verification keys out is accepted (row: a release manifest that takes the parameter files and also leaves the verification keys out)",
          "if not any(expression.match(path) for expression in include_expressions) or any(expression.match(path) for expression in exclude_expressions):",
          "if not any(expression.match(path) for expression in include_expressions):", CHECK_3_GIT_THE_RELEASE_MANIFEST_AND_THE_RELEASE_TOOL),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ TYPED FACT and CONTROL of check 4 (the provenance pages)
  planted("c6_3_gate_the_typed_phrase_that_every_provenance_page_must_say_is_not_the_one_of_the_pages", "the gate requires a phrase that no page says: the real pages are judged not to say it",
          'PHRASES_THAT_EVERY_PROVENANCE_PAGE_MUST_CONTAIN = ("DEVELOPMENT ONLY, NOT A CEREMONY",)', 'PHRASES_THAT_EVERY_PROVENANCE_PAGE_MUST_CONTAIN = ("DEVELOPMENT ONLY, NOT A CEREMONY AT ALL",)',
          CHECK_4_THE_PROVENANCE_PAGES),
  planted("c6_3_gate_a_page_that_is_not_the_rendering_of_its_record_is_accepted_if_it_says_the_phrases", "a page that holds every phrase and hash but is not what the tool renders from the record (a line more) is accepted (row: one line more that no phrase check reads)",
          "if page_text != rendered:", "if False:  # MUTATION", CHECK_4_THE_PROVENANCE_PAGES),
  # the three below are for the control that judges an unchanged page in a tree without the receipts of gate C2.10 (a checkout of the release carries no evidence/), added 2026-12-19 (DECISIONS F77)
  planted("c6_3_gate_a_tree_without_receipts_is_not_told_why_the_page_is_reported", "the report of a page that quotes receipts which the tree does not have does not say why: a reader of the release is told to regenerate a page that cannot be regenerated there (row: the unchanged page judged in a tree without the receipts)",
          'explanation_of_a_tree_that_has_no_receipts = "" if receipts_file.is_file() else (', 'explanation_of_a_tree_that_has_no_receipts = "" if True else (  # MUTATION', CHECK_4_THE_PROVENANCE_PAGES),
  planted("c6_3_gate_the_page_is_judged_in_a_tree_without_receipts_while_the_receipts_are_still_there", "the control that judges a page in a tree without receipts leaves the page maker pointed at the receipts that exist: nothing is reported, and the control must notice that it proved nothing",
          '= PROJECT_ROOT / "build" / "scratch_c6_3" / "a_directory_that_does_not_exist" / path_of_the_real_receipts_file.name', '= path_of_the_real_receipts_file  # MUTATION', CHECK_4_THE_PROVENANCE_PAGES),
  planted("c6_3_gate_the_page_of_the_hermez_set_is_judged_in_a_tree_without_receipts_instead_of_the_pse_set", "the control is made for the set whose page quotes no receipt (the Hermez set) instead of the sets whose pages do: nothing is reported for it, and the control must notice",
          "if the_page_of_this_set_quotes_the_receipts_of_gate_c2_10:", "if not the_page_of_this_set_quotes_the_receipts_of_gate_c2_10:", CHECK_4_THE_PROVENANCE_PAGES),
]

DEFINITIONS_OF_CHECK_5_OF_GATE_C6_3: List[MutationDefinitionOfTheGate] = [
  planted("c6_3_gate_the_typed_number_of_ok_lines_of_the_rsa_run_is_nine", "the gate expects 9 OK lines of the parameter tool for the RSA set; it prints 8",
          '"number_of_ok_lines_of_the_routine_run": 8,', '"number_of_ok_lines_of_the_routine_run": 9,', CHECK_5_THE_PARAMETER_TOOL_PASSES_FOR_BOTH_SETS),
  planted("c6_3_gate_the_typed_number_of_skip_lines_of_the_rsa_run_is_one", "the gate expects a SKIP line of the parameter tool for the RSA set; the tool prints none",
          '"number_of_skip_lines_of_the_routine_run": 0,', '"number_of_skip_lines_of_the_routine_run": 1,', CHECK_5_THE_PARAMETER_TOOL_PASSES_FOR_BOTH_SETS),
  planted("c6_3_gate_the_typed_number_of_ok_lines_of_the_p256_run_is_seven", "the gate expects 7 OK lines of the parameter tool for the P-256 set; it prints 6",
          '"number_of_ok_lines_of_the_routine_run": 6,', '"number_of_ok_lines_of_the_routine_run": 7,', CHECK_5_THE_PARAMETER_TOOL_PASSES_FOR_BOTH_SETS),
  planted("c6_3_gate_the_typed_number_of_skip_lines_of_the_p256_run_is_zero", "the gate expects no SKIP line of the parameter tool for the P-256 set; the tool prints one (the skipped zkey verify)",
          '"number_of_skip_lines_of_the_routine_run": 1,', '"number_of_skip_lines_of_the_routine_run": 0,', CHECK_5_THE_PARAMETER_TOOL_PASSES_FOR_BOTH_SETS),
  planted("c6_3_gate_the_typed_last_line_of_the_parameter_tool_says_one_failure", "the gate expects the summary line of the tool to count a failure",
          'output_lines[-1] == "CHECKED 1 parameter sets; failures: 0"', 'output_lines[-1] == "CHECKED 1 parameter sets; failures: 1"', CHECK_5_THE_PARAMETER_TOOL_PASSES_FOR_BOTH_SETS),
  planted("c6_3_gate_the_typed_words_of_the_constraint_count_line_are_not_the_ones_of_the_tool", "the gate looks for other words than the ones that the tool prints for the recompiled circuit",
          '''f"{expected['constraint_count']} constraints" in line for line in ok_lines''', '''f"{expected['constraint_count']} constraintsx" in line for line in ok_lines''', CHECK_5_THE_PARAMETER_TOOL_PASSES_FOR_BOTH_SETS),
  planted("c6_3_gate_the_typed_words_that_a_skip_line_must_say_are_not_the_ones_of_the_tool", "the gate requires other words in a SKIP line than the ones that the tool prints (NOT counted as passed)",
          'require_that("NOT counted as passed" in skip_line,', 'require_that("NOT counted as passedx" in skip_line,', CHECK_5_THE_PARAMETER_TOOL_PASSES_FOR_BOTH_SETS),
]

DEFINITIONS_OF_CHECK_6_OF_GATE_C6_3: List[MutationDefinitionOfTheGate] = [
  planted("c6_3_gate_the_planted_damage_of_the_verification_key_is_not_a_change_of_a_value", "the damage of the verification key changes no value (a rewritten key with the same parsed content): the tool cannot report a key that is not the derived one, and the gate must notice that nothing was reported",
          'damaged_verification_key["nPublic"] = damaged_verification_key["nPublic"] - 1', 'damaged_verification_key["nPublic"] = damaged_verification_key["nPublic"] - 0', CHECK_6_THE_PARAMETER_TOOL_HAS_TEETH_ON_COPIES_OF_THE_RSA_SET),
  planted("c6_3_gate_the_planted_damage_of_the_witness_calculator_is_not_made", "the witness calculator is not damaged: the tool cannot report its hash",
          'witness_calculator_path.write_bytes(witness_calculator_path.read_bytes() + b"\\x00")', 'witness_calculator_path.write_bytes(witness_calculator_path.read_bytes() + b"")', CHECK_6_THE_PARAMETER_TOOL_HAS_TEETH_ON_COPIES_OF_THE_RSA_SET),
  planted("c6_3_gate_the_planted_damage_of_the_recorded_proving_key_hash_is_not_made", "the recorded hash of the proving key is not changed: the tool cannot report it",
          'damaged_record["installed_files_sha256"][f"{circuit_name}.zkey"] = "0" * 64', 'damaged_record["installed_files_sha256"][f"{circuit_name}.zkey"] = damaged_record["installed_files_sha256"][f"{circuit_name}.zkey"]',
          CHECK_6_THE_PARAMETER_TOOL_HAS_TEETH_ON_COPIES_OF_THE_RSA_SET),
  planted("c6_3_gate_the_planted_damage_of_the_recorded_constraint_file_hash_is_not_made", "the recorded hash of the constraint file is not changed: the tool cannot report a recompiled circuit that does not have it",
          'damaged_record["r1cs_sha256"] = "0" * 64', 'damaged_record["r1cs_sha256"] = damaged_record["r1cs_sha256"]', CHECK_6_THE_PARAMETER_TOOL_HAS_TEETH_ON_COPIES_OF_THE_RSA_SET),
  planted("c6_3_gate_the_typed_name_of_the_failure_for_the_verification_key_hash_is_not_the_one_of_the_tool", "the gate looks for another name of a failure than the one that the tool prints for a verification key whose hash is not the recorded one",
          '("SHA-256 of verification_key.json equals the record",', '("SHA-256 of verification_key.json equals the recordx",', CHECK_6_THE_PARAMETER_TOOL_HAS_TEETH_ON_COPIES_OF_THE_RSA_SET),
  planted("c6_3_gate_the_typed_name_of_the_failure_for_the_recompiled_circuit_is_not_the_one_of_the_tool", "the gate looks for another name of a failure than the one that the tool prints for a recompiled circuit that does not have the recorded constraint file",
          '"the circuit recompiled from the source tree has the recorded constraint file" in failure', '"the circuit recompiled from the source tree has the recorded constraint filex" in failure',
          CHECK_6_THE_PARAMETER_TOOL_HAS_TEETH_ON_COPIES_OF_THE_RSA_SET),
]
