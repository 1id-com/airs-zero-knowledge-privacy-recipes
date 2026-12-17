// Development tool (not part of the released library): runs the test vector files of vectors/ (format airs-zkpr-test-vectors-v1, see vectors/README.md) with the JAVASCRIPT library, and says,
// case by case, whether the library gives the verdict that the vector file expects. It runs on its own with Node (no Python): the same files are run by tools/run_test_vectors_with_the_python_library.py.
//
// Usage (from the project root):  node tools/run_test_vectors_with_the_javascript_library.mjs vectors/*.json [--report-file PATH]
// Exit status 0 only when every case of every file gave its expected verdict; 1 when a case did not; 2 when a file or a case cannot be run at all.
//
// FUNCTION vectors name a batch command and one operation of the core runner of this directory (tools/node_command_runner_for_the_javascript_library_core.mjs, the JavaScript side of the batch commands
// that both libraries have); the outcome must be { ok: true, value } or, for an input that must be refused, { ok: false } (the kind of error is not compared: it differs between languages by name).
// PRESENTATION vectors: the `verifier_world` of the file (the keys and the signed roots that the verifier trusts, and its options) is turned into the library's own objects with the library's own
// functions (trust_signed_list_roots, trust_signed_marks_roots); every SEQUENCE of cases gets fresh registries (challenge registry; for R3 a participation registry; for R4 a seen-ticket registry); each
// case calls the recipe's PUBLIC verify function with the options of the world, the options of the case (`options_override`) and the presentation. The verdict is compared member by member with the
// `expected` object of the case: every member named there must be equal; a verdict member that `expected` does not name is not compared. The code contains no cryptography of its own.
import { readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { basename, dirname, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";
import { SingleUseChallengeRegistryHeldInProcessMemory } from "../javascript/src/core/single_use_challenge_registry.mjs";
import { trust_signed_list_roots } from "../javascript/src/core/signed_root_records.mjs";
import { trust_signed_marks_roots } from "../javascript/src/core/signed_marks_root_records.mjs";
import { shut_down_the_worker_threads_that_snarkjs_keeps_for_proving } from "../javascript/src/engines/snarkjs_groth16_engines.mjs";

const VECTOR_FILE_FORMAT_TEXT = "airs-zkpr-test-vectors-v1";
const DIRECTORY_OF_THIS_TOOL = dirname(fileURLToPath(import.meta.url));
const PATH_OF_THE_CORE_COMMAND_RUNNER = resolve(DIRECTORY_OF_THIS_TOOL, "node_command_runner_for_the_javascript_library_core.mjs");
const PATH_OF_THE_R5_DRIVER = resolve(DIRECTORY_OF_THIS_TOOL, "node_sealed_identifier_driver_for_the_javascript_gates.mjs");
// the batch command of the recipe R5's core operations (identifiers, boxes, key shares): run by the R5 driver here and by tools/phase5_cross_language_helpers.py in the Python runner
const NAME_OF_THE_BATCH_COMMAND_OF_THE_R5_CORE_OPERATIONS = "r5_core_operations";

// recipe directory -> [module file (below recipes/<directory>/javascript/), name of the public verify function]: the names that vectors/README.md promises
const MODULE_FILE_AND_VERIFY_FUNCTION_NAME_BY_RECIPE_DIRECTORY = {
  "r1-scoped-nickname-presentation": ["scoped_nickname_presentation.mjs", "verify_scoped_nickname_presentation"],
  "r2-list-membership-property-proof": ["list_membership_property_proof.mjs", "verify_list_membership_property_presentation"],
  "r3-one-participation-per-hardware-unit": ["one_participation_per_hardware_unit.mjs", "verify_one_participation_presentation"],
  "r4-speed-limit-numbered-tickets": ["speed_limit_numbered_tickets.mjs", "verify_speed_limit_presentation"],
  "r5-sealed-identifier-for-disclosure-agent": ["sealed_identifier_for_disclosure_agent.mjs", "verify_sealed_identifier_presentation"],
  "r8-invisible-reputation-presentation": ["invisible_reputation_presentation.mjs", "verify_invisible_reputation_presentation"],
  // Level B (RC-24): ONE recipe directory serves two vector files (r1-level-b-rsa-2048-hardware-key.json and r1-level-b-p256-hardware-key.json); the verifier world of each file names its
  // key type in options.hardware_key_type_name
  "r1-level-b-hardware-key-for-the-scoped-nickname": ["scoped_nickname_with_hardware_key_presentation.mjs", "verify_scoped_nickname_with_hardware_key_presentation"]
};

class VectorFileCannotBeRun extends Error {}

function is_a_plain_json_object(value) { return value !== null && typeof value === "object" && !Array.isArray(value); }

function json_values_are_equal(first_value, second_value) {
  if (Array.isArray(first_value) || Array.isArray(second_value)) {
    return Array.isArray(first_value) && Array.isArray(second_value) && first_value.length === second_value.length
      && first_value.every((member, position) => json_values_are_equal(member, second_value[position]));
  }
  if (is_a_plain_json_object(first_value) || is_a_plain_json_object(second_value)) {
    if (!(is_a_plain_json_object(first_value) && is_a_plain_json_object(second_value))) { return false; }
    const first_names = Object.keys(first_value).sort();
    const second_names = Object.keys(second_value).sort();
    return json_values_are_equal(first_names, second_names) && first_names.every((name) => json_values_are_equal(first_value[name], second_value[name]));
  }
  return first_value === second_value;
}

function read_a_vector_file_as_strict_json(path_of_the_file) {
  const text = readFileSync(path_of_the_file, "utf8");
  let document;
  try { document = JSON.parse(text); } catch (problem) { throw new VectorFileCannotBeRun(`${path_of_the_file}: cannot be read as JSON`); }
  if (!is_a_plain_json_object(document) || document.vector_file_format !== VECTOR_FILE_FORMAT_TEXT) {
    throw new VectorFileCannotBeRun(`${basename(path_of_the_file)}: not a vector file of format ${VECTOR_FILE_FORMAT_TEXT}`);
  }
  return document;
}

function list_the_members_of_expected_that_the_verdict_does_not_equal(expected, verdict) {
  return Object.keys(expected).filter((member_name) => !(member_name in verdict) || !json_values_are_equal(verdict[member_name], expected[member_name]));
}

function build_the_signed_roots_of_one_case(world, one_case) {
  const roots_override = one_case.roots_override || {};
  const list_records = roots_override.signed_root_records !== undefined ? roots_override.signed_root_records : (world.signed_root_records || []);
  const list_keys = roots_override.trusted_publisher_public_keys_hexadecimal !== undefined ? roots_override.trusted_publisher_public_keys_hexadecimal : (world.trusted_publisher_public_keys_hexadecimal || []);
  const trusted_list_roots = roots_override.records_passed_without_verification === true ? [...list_records] : trust_signed_list_roots([...list_records], [...list_keys]);
  const marks_override = one_case.marks_roots_override || {};
  const marks_records = marks_override.signed_marks_root_records !== undefined ? marks_override.signed_marks_root_records : world.signed_marks_root_records;
  if (marks_records === undefined || marks_records === null) { return [trusted_list_roots, null]; }
  const marks_keys = marks_override.trusted_mark_publisher_public_keys_hexadecimal !== undefined ? marks_override.trusted_mark_publisher_public_keys_hexadecimal : (world.trusted_mark_publisher_public_keys_hexadecimal || []);
  const trusted_marks_roots = marks_override.records_passed_without_verification === true ? [...marks_records] : trust_signed_marks_roots([...marks_records], [...marks_keys]);
  return [trusted_list_roots, trusted_marks_roots];
}

function make_the_fresh_registries_of_one_sequence(recipe_directory, recipe_module) {
  const registries = { challenge_registry: new SingleUseChallengeRegistryHeldInProcessMemory() };
  if (recipe_directory === "r3-one-participation-per-hardware-unit") { registries.participation_registry = new recipe_module.ParticipationRegistryHeldInProcessMemory(); }
  if (recipe_directory === "r4-speed-limit-numbered-tickets") { registries.seen_ticket_registry = new recipe_module.SeenTicketRegistryHeldInProcessMemory(); }
  return registries;
}

async function run_one_presentation_case_with_the_javascript_library(verify_function, world, registries_of_the_sequence, one_case) {
  const options = { ...(world.options || {}), ...(one_case.options_override || {}) };
  const [trusted_list_roots, trusted_marks_roots] = build_the_signed_roots_of_one_case(world, one_case);
  options.trusted_signed_list_roots = trusted_list_roots;
  if (trusted_marks_roots !== null) { options.trusted_signed_marks_roots = trusted_marks_roots; }
  if ("disclosure_agent_public_key_decimal_texts" in options) {
    const pair_of_decimal_texts = options.disclosure_agent_public_key_decimal_texts;
    delete options.disclosure_agent_public_key_decimal_texts;
    options.disclosure_agent_public_key = [BigInt(pair_of_decimal_texts[0]), BigInt(pair_of_decimal_texts[1])];
  }
  options.presentation = one_case.presentation;
  options.expected_challenge = one_case.expected_challenge;
  Object.assign(options, registries_of_the_sequence);
  const started_at = performance.now();
  let verdict;
  try {
    verdict = JSON.parse(JSON.stringify(await verify_function(options)));
  } catch (problem) {
    // a library that throws on a presentation instead of refusing it is a finding, reported as a mismatch
    verdict = { raised_an_exception_of_class: problem && problem.constructor ? problem.constructor.name : "unknown" };
  }
  verdict.seconds_taken_not_compared = Math.round(performance.now() - started_at) / 1000;
  return verdict;
}

async function run_the_presentation_vectors_of_one_file(document, case_reports) {
  const presentation_vectors = document.presentation_vectors;
  if (presentation_vectors === undefined || presentation_vectors === null) { return; }
  const recipe_directory = document.recipe_directory;
  if (!(recipe_directory in MODULE_FILE_AND_VERIFY_FUNCTION_NAME_BY_RECIPE_DIRECTORY)) {
    throw new VectorFileCannotBeRun(`${recipe_directory}: this recipe has no presentation vectors in format ${VECTOR_FILE_FORMAT_TEXT}`);
  }
  const [module_file_name, verify_function_name] = MODULE_FILE_AND_VERIFY_FUNCTION_NAME_BY_RECIPE_DIRECTORY[recipe_directory];
  const recipe_module = await import(pathToFileURL(resolve(DIRECTORY_OF_THIS_TOOL, "..", "recipes", recipe_directory, "javascript", module_file_name)).href);
  const verify_function = recipe_module[verify_function_name];
  if (presentation_vectors.verify_function !== verify_function_name) {
    throw new VectorFileCannotBeRun(`${recipe_directory}: the file names the verify function ${JSON.stringify(presentation_vectors.verify_function)}, this runner knows ${JSON.stringify(verify_function_name)}`);
  }
  for (const sequence of presentation_vectors.sequences) {
    const registries_of_the_sequence = make_the_fresh_registries_of_one_sequence(recipe_directory, recipe_module);
    for (const one_case of sequence.cases) {
      const verdict = await run_one_presentation_case_with_the_javascript_library(verify_function, presentation_vectors.verifier_world, registries_of_the_sequence, one_case);
      const differing_members = list_the_members_of_expected_that_the_verdict_does_not_equal(one_case.expected, verdict);
      case_reports.push({ kind: "presentation", file: recipe_directory, sequence: sequence.name, case: one_case.name, matches_the_expectation: differing_members.length === 0,
                          members_that_differ: differing_members, expected: one_case.expected, verdict });
    }
  }
}

function run_the_function_vectors_of_one_file(document, case_reports) {
  const vectors_by_batch_command = new Map();
  for (const function_vector of (document.function_vectors || [])) {
    if (!vectors_by_batch_command.has(function_vector.batch_command)) { vectors_by_batch_command.set(function_vector.batch_command, []); }
    vectors_by_batch_command.get(function_vector.batch_command).push(function_vector);
  }
  for (const [batch_command, vectors_of_this_command] of vectors_by_batch_command) {
    // the R5 core operations (identifiers, boxes, key shares) are run by the R5 driver, every other batch command by the core command runner
    const is_an_r5_command = batch_command === NAME_OF_THE_BATCH_COMMAND_OF_THE_R5_CORE_OPERATIONS;
    const request = is_an_r5_command ? { command: "core_operations", operations: vectors_of_this_command.map((vector) => vector.operation) }
                                     : { command: batch_command, operations: vectors_of_this_command.map((vector) => vector.operation) };
    const completed = spawnSync(process.execPath, [is_an_r5_command ? PATH_OF_THE_R5_DRIVER : PATH_OF_THE_CORE_COMMAND_RUNNER], {
      input: JSON.stringify(request), encoding: "utf8", cwd: resolve(DIRECTORY_OF_THIS_TOOL, ".."), maxBuffer: 256 * 1024 * 1024 });
    if (completed.status !== 0 || completed.stdout.trim() === "") {
      throw new VectorFileCannotBeRun(`the command runner failed for ${batch_command} (exit ${completed.status}): ${String(completed.stderr).slice(-400)}`);
    }
    const outcomes = is_an_r5_command ? JSON.parse(completed.stdout).outcomes : JSON.parse(completed.stdout).result;
    vectors_of_this_command.forEach((function_vector, position) => {
      const outcome = outcomes[position];
      const verdict = { ok: outcome.ok };
      if (outcome.ok) { verdict.value = outcome.value; }
      const differing_members = list_the_members_of_expected_that_the_verdict_does_not_equal(function_vector.expected, verdict);
      case_reports.push({ kind: "function", file: document.recipe_directory, sequence: batch_command, case: function_vector.name, matches_the_expectation: differing_members.length === 0,
                          members_that_differ: differing_members, expected: function_vector.expected, verdict });
    });
  }
}

async function main() {
  const command_line_arguments = process.argv.slice(2);
  const vector_file_paths = [];
  let report_file_path = null;
  for (let position = 0; position < command_line_arguments.length; position += 1) {
    if (command_line_arguments[position] === "--report-file") { report_file_path = command_line_arguments[position + 1]; position += 1; } else { vector_file_paths.push(command_line_arguments[position]); }
  }
  if (vector_file_paths.length === 0) { process.stderr.write("usage: node tools/run_test_vectors_with_the_javascript_library.mjs vectors/*.json [--report-file PATH]\n"); return 2; }
  const case_reports = [];
  try {
    for (const vector_file_path of vector_file_paths) {
      const document = read_a_vector_file_as_strict_json(vector_file_path);
      const number_of_cases_before_this_file = case_reports.length;
      run_the_function_vectors_of_one_file(document, case_reports);
      await run_the_presentation_vectors_of_one_file(document, case_reports);
      process.stdout.write(`${basename(vector_file_path)}: ${case_reports.length - number_of_cases_before_this_file} cases\n`);
    }
  } catch (problem) {
    if (problem instanceof VectorFileCannotBeRun) { process.stderr.write(`CANNOT RUN: ${problem.message}\n`); return 2; }
    throw problem;
  }
  let number_of_mismatches = 0;
  for (const report of case_reports) {
    if (report.matches_the_expectation) {
      process.stdout.write(`  PASS  ${report.file} / ${report.sequence} / ${report.case}\n`);
    } else {
      number_of_mismatches += 1;
      process.stdout.write(`  FAIL  ${report.file} / ${report.sequence} / ${report.case}: members that differ ${JSON.stringify(report.members_that_differ)}; expected ${JSON.stringify(report.expected).slice(0, 300)}; found ${JSON.stringify(report.verdict).slice(0, 300)}\n`);
    }
  }
  if (report_file_path !== null) { writeFileSync(report_file_path, JSON.stringify({ runner: "javascript", cases: case_reports }, null, 1) + "\n"); }
  process.stdout.write(`VECTORS (JavaScript library): ${case_reports.length} cases, ${number_of_mismatches} mismatches\n`);
  return number_of_mismatches === 0 ? 0 : 1;
}

let exit_status = 2;
try { exit_status = await main(); } finally { await shut_down_the_worker_threads_that_snarkjs_keeps_for_proving(); }
process.exit(exit_status);
