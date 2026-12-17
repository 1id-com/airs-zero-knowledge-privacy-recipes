// Development tool (not part of the released library): lets a Python gate run a SCRIPTED SCENARIO of recipe R4 "Speed Limit" inside ONE Node process, through the REAL public
// functions of the JavaScript library (`javascript/src/index.mjs`; the gate never re-implements anything of the component under test).
//
// Why a scenario and not one call at a time (as tools/node_recipe_driver_for_the_javascript_library_gates.mjs does for R1 to R3): R4 is stateful. The agent's ticket book must remember
// the places it reserved, and each relying party's registries must remember the tickets and challenges it has seen, from one step to the next; the gates compare what happens over a
// whole sequence of steps with what the Python library does for the same sequence. Named books and named servers (a server = one seen-ticket registry and one challenge registry, as
// one process of a relying party would have) are created on first use and live for the rest of the request.
//
// Protocol: ONE JSON request on standard input, ONE JSON reply on standard output. Test data only: the request may hold a test world's secrets.
//   { "trusted_signed_list_root_records": [...], "trusted_publisher_public_keys_hexadecimal": [...], "steps": [ <step>, ... ] }
// Every step has "name" and "action"; the reply is { "ok": true, "steps": [ { "name": ..., "action": ..., "ok": true|false, ...outcome... }, ... ] } with one entry per step, in order.
// A step that the library refuses is an outcome (ok false with error_name, reason_code and message), not the end of the scenario. Actions:
//   "create"                { "book": "<book name>", "options": {options of create_speed_limit_presentation, with "secret_scalar_decimal_text" for the secret and
//                             optionally "ticket_book_is_none_for_the_test": true to pass NO book, and optionally "engine_for_the_test": "crashes_before_proving" or
//                             "spy_on_the_reservation_then_prove_for_real" (see make_the_proof_engine_for_the_test)} }   -> { presentation, observations, seconds }
//   "verify"                { "server": "<server name>", "presentation": {...}, "options": {options of verify_speed_limit_presentation except the presentation, the roots and the
//                             registries}, "trusted_signed_list_root_records": [optional, replaces the request's for this step] }   -> { result }
//   "verify_all_at_once"    { "server": ..., "cases": [ { "name": ..., "presentation": ..., "options": ... }, ... ] }   -> { results: [ {name, result}, ... ] }  (Promise.all on ONE server)
//   "export_registry"       { "server": ... }                                                                -> { records }
//   "import_registry"       { "server": ..., "records": {...} }                                              -> { newly_recovered_keys: [ {epoch, agent_key}, ... ] }
//   "list_recovered_keys"   { "server": ..., "epoch": "0x..." }                                              -> { agent_keys: [ "0x...", ... ] }
//   "count_reserved_places" { "book": ..., "book_identity": "0x..." }                                        -> { number_of_places_reserved }
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { SingleUseChallengeRegistryHeldInProcessMemory } from "../javascript/src/core/single_use_challenge_registry.mjs";
import { decode_field_element_from_wire_text, encode_field_element_as_wire_text } from "../javascript/src/core/protocol_conventions_and_encodings.mjs";
import { trust_signed_list_roots } from "../javascript/src/core/signed_root_records.mjs";
import { compute_the_book_identity_of_an_agent_for_one_epoch } from "../javascript/src/core/speed_limit_tickets_and_the_tripwire.mjs";
import { shut_down_the_worker_threads_that_snarkjs_keeps_for_proving } from "../javascript/src/engines/snarkjs_groth16_engines.mjs";
import { get_default_groth16_generation_engine } from "../javascript/src/presentations/list_membership_presentations.mjs";
import {
  SeenTicketRegistryHeldInProcessMemory, SpeedLimitTicketBookHeldInProcessMemory, create_speed_limit_presentation, verify_speed_limit_presentation } from "../javascript/src/index.mjs";

function describe_failure(problem) {
  return { ok: false, error_name: problem && problem.name ? problem.name : "Error", reason_code: problem && problem.reason_code ? problem.reason_code : null,
           message: String(problem && problem.message ? problem.message : problem).slice(0, 400) };
}

function make_the_state_of_one_scenario(request) {
  return {
    request,
    books_by_name: new Map(),
    servers_by_name: new Map()
  };
}

function get_or_create_the_book_named(state, book_name) {
  if (!state.books_by_name.has(book_name)) { state.books_by_name.set(book_name, new SpeedLimitTicketBookHeldInProcessMemory()); }
  return state.books_by_name.get(book_name);
}

function get_or_create_the_server_named(state, server_name) {
  if (!state.servers_by_name.has(server_name)) {
    state.servers_by_name.set(server_name, { seen_ticket_registry: new SeenTicketRegistryHeldInProcessMemory(), challenge_registry: new SingleUseChallengeRegistryHeldInProcessMemory() });
  }
  return state.servers_by_name.get(server_name);
}

function trusted_roots_for_one_step(state, step) {
  const records = step.trusted_signed_list_root_records === undefined ? state.request.trusted_signed_list_root_records : step.trusted_signed_list_root_records;
  return trust_signed_list_roots(records, state.request.trusted_publisher_public_keys_hexadecimal);
}

function make_the_proof_engine_for_the_test(engine_name_for_the_test, book, secret_scalar, observations) {
  // The proof engine is a documented, replaceable interface of the library (`groth16_proof_generation_engine`); these two engines let a gate watch or break the step in which the
  // library proves. `spy_on_the_reservation_then_prove_for_real` records how many places the agent's book had reserved at the moment proving began, then proves with the real engine.
  if (engine_name_for_the_test === "crashes_before_proving") {
    return { generate_groth16_proof_from_circuit_input: async () => { throw new Error("the proof engine crashed (a test double that always fails)"); } };
  }
  if (engine_name_for_the_test === "spy_on_the_reservation_then_prove_for_real") {
    return {
      generate_groth16_proof_from_circuit_input: async (artifact_paths, circuit_input) => {
        const book_identity = compute_the_book_identity_of_an_agent_for_one_epoch(secret_scalar, BigInt(circuit_input.epoch));
        observations.number_of_places_reserved_when_proving_began = book.number_of_ticket_places_reserved_in_this_book(book_identity);
        observations.ticket_place_in_the_circuit_input = Number(circuit_input.ticket_place);
        return get_default_groth16_generation_engine().generate_groth16_proof_from_circuit_input(artifact_paths, circuit_input);
      }
    };
  }
  throw new RangeError("unknown engine_for_the_test");
}

async function run_the_create_step(state, step) {
  const options = { ...step.options };
  options.secret_scalar = BigInt(options.secret_scalar_decimal_text);
  delete options.secret_scalar_decimal_text;
  const book_is_none = options.ticket_book_is_none_for_the_test === true;
  delete options.ticket_book_is_none_for_the_test;
  const book = get_or_create_the_book_named(state, step.book);
  options.ticket_book = book_is_none ? undefined : book;
  const observations = {};
  if (options.engine_for_the_test !== undefined) { options.groth16_proof_generation_engine = make_the_proof_engine_for_the_test(options.engine_for_the_test, book, options.secret_scalar, observations); }
  delete options.engine_for_the_test;
  const started = performance.now();
  const presentation = await create_speed_limit_presentation(options);
  return { ok: true, presentation, observations, seconds: (performance.now() - started) / 1000 };
}

async function verify_one_presentation_on_one_server(state, step, presentation, options) {
  const server = get_or_create_the_server_named(state, step.server);
  return verify_speed_limit_presentation({
    ...options, presentation, trusted_signed_list_roots: trusted_roots_for_one_step(state, step), challenge_registry: server.challenge_registry, seen_ticket_registry: server.seen_ticket_registry });
}

async function run_the_step(state, step) {
  if (step.action === "create") { return run_the_create_step(state, step); }
  if (step.action === "verify") { return { ok: true, result: await verify_one_presentation_on_one_server(state, step, step.presentation, step.options) }; }
  if (step.action === "verify_all_at_once") {
    const results = await Promise.all(step.cases.map(async (one_case) => ({ name: one_case.name, result: await verify_one_presentation_on_one_server(state, step, one_case.presentation, one_case.options) })));
    return { ok: true, results };
  }
  if (step.action === "export_registry") { return { ok: true, records: get_or_create_the_server_named(state, step.server).seen_ticket_registry.export_every_record_for_comparison_with_another_registry() }; }
  if (step.action === "import_registry") {
    const newly_recovered = get_or_create_the_server_named(state, step.server).seen_ticket_registry.import_the_records_of_another_registry_and_return_the_newly_recovered_keys(step.records);
    return { ok: true, newly_recovered_keys: newly_recovered.map(([epoch, agent_key]) => ({ epoch: encode_field_element_as_wire_text(epoch), agent_key: encode_field_element_as_wire_text(agent_key) })) };
  }
  if (step.action === "list_recovered_keys") {
    const keys = get_or_create_the_server_named(state, step.server).seen_ticket_registry.list_the_recovered_agent_keys_of_one_epoch(decode_field_element_from_wire_text(step.epoch, "epoch"));
    return { ok: true, agent_keys: keys.map((key) => encode_field_element_as_wire_text(key)) };
  }
  if (step.action === "count_reserved_places") {
    return { ok: true, number_of_places_reserved: get_or_create_the_book_named(state, step.book).number_of_ticket_places_reserved_in_this_book(decode_field_element_from_wire_text(step.book_identity, "book identity")) };
  }
  throw new RangeError(`unknown action ${JSON.stringify(step.action)}`);
}

async function main() {
  let request;
  try {
    request = JSON.parse(readFileSync(0, "utf8"));
  } catch (problem) {
    process.stdout.write(JSON.stringify({ ok: false, error_name: "RequestNotJson", reason_code: null, message: "the request on standard input is not valid JSON" }));
    return;
  }
  try {
    const state = make_the_state_of_one_scenario(request);
    const outcomes = [];
    for (const step of request.steps) {
      let outcome;
      try {
        outcome = await run_the_step(state, step);
      } catch (problem) {
        outcome = describe_failure(problem);
      }
      outcomes.push({ name: step.name, action: step.action, ...outcome });
    }
    process.stdout.write(JSON.stringify({ ok: true, steps: outcomes })); // a bigint in an outcome would throw here and show up as a failure of the driver: nothing is silently converted
  } catch (problem) {
    process.stdout.write(JSON.stringify(describe_failure(problem)));
  } finally {
    await shut_down_the_worker_threads_that_snarkjs_keeps_for_proving();
  }
}

await main();
