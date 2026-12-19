// Development tool (not part of the released library). The program of the page of gate C8.4 (page_that_runs_the_library_in_a_browser.html). The address of the page names the mode:
//
//   ?mode=shims            runs the cases of the shims (the same cases and the same program as in Node: tests_of_the_shims_that_run_the_same_in_node_and_in_the_browser.mjs)
//   ?mode=vectors          loads the library, runs every presentation case of the vector files that the gate names, with the verifier world of each file, as the Node runner of gate C8.1 does
//   ?mode=without_globals  tries to load the library WITHOUT the two Node globals that the page normally defines, and reports what happens (the evidence that the library needs them)
//   ?mode=proof            makes ONE real R1 presentation in the page with the library's own prover (the circuit's wasm and zkey are fetched), and verifies it in the page
//
// Whatever happens, the page POSTS ONE result document to /result (the server of the gate keeps the first one) and does nothing else on the network: it asks for files by their paths in the repository
// tree, and for the gate's own inputs under /gate_inputs/. A failure of the page is part of the result (page_failure), never silence.
import { install_the_two_node_globals_that_the_library_reads, NAMES_OF_THE_GLOBALS_THAT_THIS_MODULE_DEFINES } from "/tools/browser/install_the_two_node_globals_that_the_library_reads_on_a_browser_page.mjs";

import { take_the_verdicts_of_snarkjs_recorded_since_the_last_take, read_the_total_number_of_groth16_verifications } from "/tools/browser/snarkjs_browser_build_with_a_recorder_of_every_groth16_verdict.mjs";

const VECTOR_FILE_FORMAT_TEXT = "airs-zkpr-test-vectors-v1";
const BASE_PATH_OF_THE_GATE_INPUTS = "/gate_inputs/";

// recipe directory -> [module file (below recipes/<directory>/javascript/), name of the public verify function]: the same table as in the Node runner of gate C8.1
const MODULE_FILE_AND_VERIFY_FUNCTION_NAME_BY_RECIPE_DIRECTORY = {
  "r1-scoped-nickname-presentation": ["scoped_nickname_presentation.mjs", "verify_scoped_nickname_presentation"],
  "r2-list-membership-property-proof": ["list_membership_property_proof.mjs", "verify_list_membership_property_presentation"],
  "r3-one-participation-per-hardware-unit": ["one_participation_per_hardware_unit.mjs", "verify_one_participation_presentation"],
  "r4-speed-limit-numbered-tickets": ["speed_limit_numbered_tickets.mjs", "verify_speed_limit_presentation"],
  "r5-sealed-identifier-for-disclosure-agent": ["sealed_identifier_for_disclosure_agent.mjs", "verify_sealed_identifier_presentation"],
  "r8-invisible-reputation-presentation": ["invisible_reputation_presentation.mjs", "verify_invisible_reputation_presentation"],
  "r1-level-b-hardware-key-for-the-scoped-nickname": ["scoped_nickname_with_hardware_key_presentation.mjs", "verify_scoped_nickname_with_hardware_key_presentation"]
};

function is_a_plain_json_object(value) { return value !== null && typeof value === "object" && !Array.isArray(value); }

function json_values_are_equal(first_value, second_value) {
  if (Array.isArray(first_value) || Array.isArray(second_value)) {
    return Array.isArray(first_value) && Array.isArray(second_value) && first_value.length === second_value.length && first_value.every((member, position) => json_values_are_equal(member, second_value[position]));
  }
  if (is_a_plain_json_object(first_value) || is_a_plain_json_object(second_value)) {
    if (!(is_a_plain_json_object(first_value) && is_a_plain_json_object(second_value))) { return false; }
    const first_names = Object.keys(first_value).sort();
    const second_names = Object.keys(second_value).sort();
    return json_values_are_equal(first_names, second_names) && first_names.every((name) => json_values_are_equal(first_value[name], second_value[name]));
  }
  return first_value === second_value;
}

function list_the_members_of_expected_that_the_verdict_does_not_equal(expected, verdict) {
  return Object.keys(expected).filter((member_name) => !(member_name in verdict) || !json_values_are_equal(verdict[member_name], expected[member_name]));
}

async function fetch_a_file_as_octets_or_throw(url_path) {
  const response = await fetch(url_path);
  if (!response.ok) { throw new Error(`the server answered ${response.status} for ${url_path}`); }
  return new Uint8Array(await response.arrayBuffer());
}

async function fetch_a_json_file_or_throw(url_path) { return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await fetch_a_file_as_octets_or_throw(url_path))); }

function describe_a_problem(problem) {
  return { name: problem && problem.name ? String(problem.name) : "unknown", message: String(problem && problem.message ? problem.message : problem).slice(0, 600),
           first_lines_of_the_stack: String(problem && problem.stack ? problem.stack : "").split("\n").slice(0, 4).join(" | ").slice(0, 600) };
}

const NUMBER_OF_CALLS_OF_EACH_WEBASSEMBLY_FUNCTION_IN_THIS_PAGE = { instantiate: 0, compile: 0, instantiateStreaming: 0, compileStreaming: 0 };

// The page counts what it asks WebAssembly to do (snarkjs builds the BN254 curve from a WebAssembly module): the evidence that a WebAssembly module was really instantiated in this browser.
function count_the_calls_that_this_page_makes_to_the_webassembly_functions() {
  for (const function_name of Object.keys(NUMBER_OF_CALLS_OF_EACH_WEBASSEMBLY_FUNCTION_IN_THIS_PAGE)) {
    const original_function = WebAssembly[function_name];
    if (typeof original_function === "function") {
      WebAssembly[function_name] = function (...arguments_of_the_call) { NUMBER_OF_CALLS_OF_EACH_WEBASSEMBLY_FUNCTION_IN_THIS_PAGE[function_name] += 1; return original_function.apply(this, arguments_of_the_call); };
    }
  }
}

function describe_the_browser() {
  const names_that_only_node_has = ["require", "module", "exports", "__dirname", "__filename", "global", "process", "Buffer"];
  return {
    types_of_the_names_that_only_node_has_before_the_page_defines_anything: Object.fromEntries(names_that_only_node_has.map((name) => [name, typeof globalThis[name]])),
    user_agent: navigator.userAgent,
    user_agent_brands: navigator.userAgentData ? navigator.userAgentData.brands.map((brand) => `${brand.brand} ${brand.version}`) : null,
    page_is_a_secure_context: window.isSecureContext === true,
    page_origin: location.origin,
    web_assembly_is_available: typeof WebAssembly === "object",
    workers_are_available: typeof Worker === "function",
    has_a_document_and_a_window: typeof document === "object" && typeof window === "object"
  };
}

async function run_the_shim_cases(result) {
  const { run_every_shim_case } = await import("/tools/browser/tests_of_the_shims_that_run_the_same_in_node_and_in_the_browser.mjs");
  const { IMPLEMENTATION_THAT_USES_THE_SHIMS } = await import("/tools/browser/implementation_of_the_shim_tests_that_uses_the_shims.mjs");
  const cases_document = await fetch_a_json_file_or_throw(BASE_PATH_OF_THE_GATE_INPUTS + "shim_cases.json");
  result.shim_outcomes = await run_every_shim_case(cases_document, { ...IMPLEMENTATION_THAT_USES_THE_SHIMS, name: "the shims, in a browser" });
}

async function put_the_files_that_the_library_reads_into_the_memory_file_system(result) {
  const fs_shim = await import("/tools/browser/shims_of_the_node_modules_that_the_library_imports/node_fs_replacement_that_reads_files_from_memory_only.mjs");
  const preload_list = await fetch_a_json_file_or_throw(BASE_PATH_OF_THE_GATE_INPUTS + "files_to_put_into_the_memory_file_system.json");
  for (const url_path of preload_list.paths) { fs_shim.put_a_file_into_the_memory_file_system(url_path, await fetch_a_file_as_octets_or_throw(url_path)); }
  result.paths_put_into_the_memory_file_system = fs_shim.list_the_paths_of_the_files_in_the_memory_file_system();
}

function build_the_signed_roots_of_one_case(world, one_case, trust_signed_list_roots, trust_signed_marks_roots) {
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

async function run_the_presentation_vectors(result) {
  const { SingleUseChallengeRegistryHeldInProcessMemory } = await import("/javascript/src/core/single_use_challenge_registry.mjs");
  const { trust_signed_list_roots } = await import("/javascript/src/core/signed_root_records.mjs");
  const { trust_signed_marks_roots } = await import("/javascript/src/core/signed_marks_root_records.mjs");
  const vector_file_names = (await fetch_a_json_file_or_throw(BASE_PATH_OF_THE_GATE_INPUTS + "vector_files_to_run.json")).file_names;
  result.cases = [];
  result.vector_files_run = [];
  for (const vector_file_name of vector_file_names) {
    const document = await fetch_a_json_file_or_throw("/vectors/" + vector_file_name);
    if (!is_a_plain_json_object(document) || document.vector_file_format !== VECTOR_FILE_FORMAT_TEXT) { throw new Error(`${vector_file_name}: not a vector file of format ${VECTOR_FILE_FORMAT_TEXT}`); }
    const presentation_vectors = document.presentation_vectors;
    if (presentation_vectors === undefined || presentation_vectors === null) { continue; }
    const recipe_directory = document.recipe_directory;
    if (!(recipe_directory in MODULE_FILE_AND_VERIFY_FUNCTION_NAME_BY_RECIPE_DIRECTORY)) { throw new Error(`${recipe_directory}: this page does not know the recipe`); }
    const [module_file_name, verify_function_name] = MODULE_FILE_AND_VERIFY_FUNCTION_NAME_BY_RECIPE_DIRECTORY[recipe_directory];
    const recipe_module = await import(`/recipes/${recipe_directory}/javascript/${module_file_name}`);
    const verify_function = recipe_module[verify_function_name];
    if (presentation_vectors.verify_function !== verify_function_name) { throw new Error(`${recipe_directory}: the file names the verify function ${presentation_vectors.verify_function}, this page knows ${verify_function_name}`); }
    const number_of_cases_before_this_file = result.cases.length;
    for (const sequence of presentation_vectors.sequences) {
      const registries = { challenge_registry: new SingleUseChallengeRegistryHeldInProcessMemory() };
      if (recipe_directory === "r3-one-participation-per-hardware-unit") { registries.participation_registry = new recipe_module.ParticipationRegistryHeldInProcessMemory(); }
      if (recipe_directory === "r4-speed-limit-numbered-tickets") { registries.seen_ticket_registry = new recipe_module.SeenTicketRegistryHeldInProcessMemory(); }
      for (const one_case of sequence.cases) {
        const world = presentation_vectors.verifier_world;
        const options = { ...(world.options || {}), ...(one_case.options_override || {}) };
        const [trusted_list_roots, trusted_marks_roots] = build_the_signed_roots_of_one_case(world, one_case, trust_signed_list_roots, trust_signed_marks_roots);
        options.trusted_signed_list_roots = trusted_list_roots;
        if (trusted_marks_roots !== null) { options.trusted_signed_marks_roots = trusted_marks_roots; }
        if ("disclosure_agent_public_key_decimal_texts" in options) {
          const pair_of_decimal_texts = options.disclosure_agent_public_key_decimal_texts;
          delete options.disclosure_agent_public_key_decimal_texts;
          options.disclosure_agent_public_key = [BigInt(pair_of_decimal_texts[0]), BigInt(pair_of_decimal_texts[1])];
        }
        options.presentation = one_case.presentation;
        options.expected_challenge = one_case.expected_challenge;
        Object.assign(options, registries);
        take_the_verdicts_of_snarkjs_recorded_since_the_last_take();
        const started_at = performance.now();
        let verdict;
        try {
          verdict = JSON.parse(JSON.stringify(await verify_function(options)));
        } catch (problem) {
          verdict = { raised_an_exception_of_class: problem && problem.constructor ? problem.constructor.name : "unknown" };
        }
        verdict.seconds_taken_not_compared = Math.round(performance.now() - started_at) / 1000;
        const differing_members = list_the_members_of_expected_that_the_verdict_does_not_equal(one_case.expected, verdict);
        result.cases.push({ kind: "presentation", file: recipe_directory, sequence: sequence.name, case: one_case.name, matches_the_expectation: differing_members.length === 0,
                            members_that_differ: differing_members, expected: one_case.expected, verdict, verdicts_of_snarkjs_for_this_case: take_the_verdicts_of_snarkjs_recorded_since_the_last_take() });
      }
    }
    result.vector_files_run.push({ file_name: vector_file_name, number_of_cases: result.cases.length - number_of_cases_before_this_file });
  }
  result.total_number_of_groth16_verifications_by_snarkjs = read_the_total_number_of_groth16_verifications();
}

async function run_the_vectors(result) {
  install_the_two_node_globals_that_the_library_reads();
  result.globals_defined_by_the_page = [...NAMES_OF_THE_GLOBALS_THAT_THIS_MODULE_DEFINES];
  await put_the_files_that_the_library_reads_into_the_memory_file_system(result);
  const library = await import("/javascript/src/index.mjs");
  result.names_exported_by_the_library_entry_module = Object.keys(library).sort();
  await run_the_presentation_vectors(result);
}

async function make_and_verify_one_r1_presentation_in_the_page(result) {
  install_the_two_node_globals_that_the_library_reads();
  result.globals_defined_by_the_page = [...NAMES_OF_THE_GLOBALS_THAT_THIS_MODULE_DEFINES];
  await put_the_files_that_the_library_reads_into_the_memory_file_system(result);
  const inputs = await fetch_a_json_file_or_throw(BASE_PATH_OF_THE_GATE_INPUTS + "proof_inputs.json");
  const recipe_module = await import("/recipes/r1-scoped-nickname-presentation/javascript/scoped_nickname_presentation.mjs");
  const { trust_signed_list_roots } = await import("/javascript/src/core/signed_root_records.mjs");
  const { SingleUseChallengeRegistryHeldInProcessMemory } = await import("/javascript/src/core/single_use_challenge_registry.mjs");
  take_the_verdicts_of_snarkjs_recorded_since_the_last_take();
  const started_at = performance.now();
  const presentation = await recipe_module.create_scoped_nickname_presentation({
    secret_scalar: BigInt(inputs.secret_scalar_decimal_text), published_list_text: inputs.published_list_text, signed_root_record: inputs.signed_root_record,
    trusted_publisher_public_keys_hexadecimal: inputs.trusted_publisher_public_keys_hexadecimal, relying_party_origin: inputs.relying_party_origin, nickname_period: inputs.nickname_period,
    challenge: inputs.challenge, now_unix_seconds: inputs.now_unix_seconds });
  result.seconds_to_create_the_presentation = Math.round(performance.now() - started_at) / 1000;
  result.presentation = presentation;
  // the page verifies its own presentation too (the gate hands the same presentation to the Python and the Node verifiers)
  const verdict = await recipe_module.verify_scoped_nickname_presentation({
    presentation, relying_party_origin: inputs.relying_party_origin, nickname_period: inputs.nickname_period, expected_challenge: inputs.challenge,
    trusted_signed_list_roots: trust_signed_list_roots([inputs.signed_root_record], inputs.trusted_publisher_public_keys_hexadecimal),
    challenge_registry: new SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds: inputs.now_unix_seconds });
  result.verdict_of_the_page_for_its_own_presentation = verdict;
  result.verdicts_of_snarkjs_when_the_page_verified_it = take_the_verdicts_of_snarkjs_recorded_since_the_last_take();
  // the signed roots that the gate planted (a signature changed, a root changed, another key ...): the Ed25519 verification of the shim decides which of them the library trusts
  result.outcomes_of_trusting_the_planted_signed_roots = [];
  for (const planted of inputs.planted_signed_roots) {
    try {
      const trusted = trust_signed_list_roots([planted.record], planted.trusted_publisher_public_keys_hexadecimal);
      result.outcomes_of_trusting_the_planted_signed_roots.push({ name: planted.name, was_trusted: true, number_of_roots_trusted: trusted.length });
    } catch (problem) {
      result.outcomes_of_trusting_the_planted_signed_roots.push({ name: planted.name, was_trusted: false, error_name: problem.name });
    }
  }
}

async function try_to_load_the_library_without_the_globals(result) {
  // no installation: the library reads `process.env` when its first modules load (and Buffer in many of them)
  const fs_shim = await import("/tools/browser/shims_of_the_node_modules_that_the_library_imports/node_fs_replacement_that_reads_files_from_memory_only.mjs");
  const preload_list = await fetch_a_json_file_or_throw(BASE_PATH_OF_THE_GATE_INPUTS + "files_to_put_into_the_memory_file_system.json");
  for (const url_path of preload_list.paths) { fs_shim.put_a_file_into_the_memory_file_system(url_path, await fetch_a_file_as_octets_or_throw(url_path)); }
  try {
    await import("/javascript/src/index.mjs");
    result.the_library_loaded_without_the_globals = true;
  } catch (problem) {
    result.the_library_loaded_without_the_globals = false;
    result.problem_when_loading_without_the_globals = describe_a_problem(problem);
  }
}

const HOST_NAMES_THAT_THE_BROWSER_MUST_NOT_BE_ABLE_TO_REACH = ["http://example.com/", "https://example.org/", "http://localhost/", "http://no-such-host.invalid/"];
const MILLISECONDS_TO_WAIT_FOR_A_HOST_NAME_PROBE = 8000;

// The browser is started with a rule that makes every host NAME except 127.0.0.1 unknown. This mode asks for a few names and records what happened: the gate demands that none was reached.
// The first address asked for is the page of the gate itself under the NAME localhost: on a machine without any network that is the one probe that is reachable when the rule is missing (the others
// fail anyway, for lack of a network), so it is the probe that shows that the rule is what keeps the names out. (The server of the gate listens on 127.0.0.1, which localhost resolves to.)
async function try_to_reach_host_names_other_than_the_server_of_the_gate(result) {
  // the same kind of request to the server of the gate (its own page) shows that the probe can tell a reachable address from one that is not
  const response_of_the_server_of_the_gate = await fetch(location.pathname, { cache: "no-store" });
  result.probe_of_the_server_of_the_gate = { address: location.pathname, was_reached: true, status: response_of_the_server_of_the_gate.status };
  result.probes_of_other_host_names = [];
  const the_server_of_the_gate_under_the_name_localhost = "http://localhost:" + location.port + location.pathname;
  for (const address of [the_server_of_the_gate_under_the_name_localhost, ...HOST_NAMES_THAT_THE_BROWSER_MUST_NOT_BE_ABLE_TO_REACH]) {
    try {
      const response = await fetch(address, { mode: "no-cors", cache: "no-store", signal: AbortSignal.timeout(MILLISECONDS_TO_WAIT_FOR_A_HOST_NAME_PROBE) });
      result.probes_of_other_host_names.push({ address, was_reached: true, response_type: response.type });
    } catch (problem) {
      result.probes_of_other_host_names.push({ address, was_reached: false, error_name: problem.name });
    }
  }
}

async function main() {
  const mode = new URLSearchParams(location.search).get("mode");
  // the names of the global object before anything of the page runs: at the end, the names that were ADDED are listed, so that the gate can show that the page defined exactly the two globals that it says
  // it defines (a page that also defined `require` or `crypto` would hide a missing import from the library, and no list that the page keeps about itself would show it)
  const names_of_the_global_object_at_the_start = new Set(Object.getOwnPropertyNames(globalThis));
  count_the_calls_that_this_page_makes_to_the_webassembly_functions();
  const result = { page_format: "airs-zkpr-browser-test-result-v1", mode, browser: describe_the_browser(), started_at_milliseconds: Math.round(performance.now()) };
  try {
    if (mode === "shims") { await run_the_shim_cases(result); }
    else if (mode === "vectors") { await run_the_vectors(result); }
    else if (mode === "proof") { await make_and_verify_one_r1_presentation_in_the_page(result); }
    else if (mode === "without_globals") { await try_to_load_the_library_without_the_globals(result); }
    else if (mode === "outside_network") { await try_to_reach_host_names_other_than_the_server_of_the_gate(result); }
    else { throw new Error(`unknown mode ${JSON.stringify(mode)}`); }
  } catch (problem) {
    result.page_failure = describe_a_problem(problem);
  }
  result.finished_at_milliseconds = Math.round(performance.now());
  result.names_added_to_the_global_object_since_the_page_started = Object.getOwnPropertyNames(globalThis).filter((name) => !names_of_the_global_object_at_the_start.has(name)).sort();
  // what the `process` of the page holds, read from the object itself: the page says that it defines `process` as an object with an EMPTY `env` (the library only looks there for two override variables), and a
  // variable in it would change where the library looks for its files without any change of the library (found by the planted defect that gives it one; the library falls back to its own place when an override names a folder that holds nothing, so only this reading shows it)
  const the_process_object_of_the_page = globalThis.process;
  result.keys_of_the_process_object_at_the_end_of_the_run = typeof the_process_object_of_the_page === "object" && the_process_object_of_the_page !== null ? Object.keys(the_process_object_of_the_page).sort() : null;
  result.keys_of_the_environment_of_the_process_object_at_the_end_of_the_run =
    typeof the_process_object_of_the_page === "object" && the_process_object_of_the_page !== null && typeof the_process_object_of_the_page.env === "object" && the_process_object_of_the_page.env !== null
      ? Object.keys(the_process_object_of_the_page.env).sort() : null;
  result.number_of_calls_of_each_webassembly_function_in_the_page = { ...NUMBER_OF_CALLS_OF_EACH_WEBASSEMBLY_FUNCTION_IN_THIS_PAGE };
  result.origins_of_the_resource_timing_entries = [...new Set(performance.getEntriesByType("resource").map((entry) => new URL(entry.name).origin))].sort();
  result.number_of_resource_timing_entries = performance.getEntriesByType("resource").length;
  await fetch("/result", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(result) });
}

main();
