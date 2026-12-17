// Development tool (not part of the released library): lets a Python gate run a SCRIPTED SCENARIO of recipe R8 "Invisible Reputation" and of the marks around it inside ONE Node process,
// through the REAL public functions of the JavaScript library (`javascript/src/index.mjs` and the core modules it re-exports; the gate never re-implements anything of the component
// under test). It has the shape of tools/node_speed_limit_scenario_driver_for_the_javascript_gates.mjs (R4); R8 needs less state: the agent keeps nothing between presentations,
// and the relying party keeps one single-use challenge registry (a "server" is one such registry, as one process of a relying party would have).
//
// Protocol: ONE JSON request on standard input, ONE JSON reply on standard output. Test data only: the request may hold a test world's secrets and throw-away issuer keys.
//   { "trusted_list_publisher_public_keys_hexadecimal": [...], "trusted_mark_publisher_public_keys_hexadecimal": [...],
//     "trusted_signed_list_root_records": [...], "trusted_signed_marks_root_records": [...], "steps": [ <step>, ... ] }
// Every step has "name" and "action"; the reply is { "ok": true, "steps": [ { "name": ..., "action": ..., "ok": true|false, ...outcome... }, ... ] } with one entry per step, in order.
// A step that the library refuses is an outcome (ok false with error_name, reason_code and message), not the end of the scenario. Actions:
//   "create"                 { "options": {options of create_invisible_reputation_presentation, with "secret_scalar_decimal_text" for the secret} }      -> { presentation, seconds }
//   "verify"                 { "server": "<server name>", "presentation": {...}, "options": {options of verify_invisible_reputation_presentation except the presentation, the roots
//                              and the registry}, "trusted_signed_list_root_records": [optional], "trusted_signed_marks_root_records": [optional] }       -> { result }
//   "verify_all_at_once"     { "server": ..., "cases": [ { "name": ..., "presentation": ..., "options": ... }, ... ] }                                     -> { results: [ {name, result}, ... ] }
//   "marks_list_facts"       { "marks_text": "<published marks list file>", "marks_tree_depth": n, "secret_scalar_decimal_text": "...", "trusted_issuers": [...] }
//                            -> { marks_root, leaves, padding_leaf, mark_digests, numbers_of_the_marks, issuer_numbers, digests_of_the_agents_own_marks, total_weight_that_counts }
//   "parse_mark"             { "mark": <any JSON value> }                                                                                                  -> { mark_as_rendered } or a failure
//   "sign_mark"              { "issuer_private_key_pem": "...", "fields": {ticket_wire_text, scope_text, challenge_wire_text, weight, reason, issuer_origin_text, expires_date_text} } -> { mark }
//   "check_mark_signature"   { "mark": {...}, "issuer_public_jwks": [...] }                                                                                -> { signature_verifies, mark_digest }
//   "sign_withdrawal"        { "issuer_private_key_pem": "...", "mark": {...}, "withdrawn_at_unix_seconds": n }                                            -> { withdrawal }
//   "check_withdrawal_signature" { "withdrawal": {...}, "issuer_public_jwks": [...] }                                                                      -> { signature_verifies }
//   "trust_marks_root"       { "record": {...}, "trusted_keys": [...] }                                                                                    -> { root, list_name, ... } or a failure
//   "expires_to_unix"        { "expires_date_text": "..." }                                                                                                -> { unix_seconds } or a failure
//   "mark_counts_at"         { "mark": <a mark as JSON>, "now_unix_seconds": n }                                                                           -> { counts } or a failure (the mark is read strictly first)
//   "list_kind_of_reason"    { "reason": "..." }                                                                                                           -> { list_kind: "bad"|"good" } or a failure
//   "render_marks_list"      { "marks_text": "<published marks list file>" }                                                                               -> { rendered_text } (read strictly, then written again) or a failure
//   "largest_refuse_at"      { "marks_tree_depth": n }                                                                                                     -> { largest_refuse_at }
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { encode_field_element_as_wire_text } from "../javascript/src/core/protocol_conventions_and_encodings.mjs";
import {
  compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text, compute_leaf_of_the_numbers_of_a_mark, compute_root_of_a_complete_marks_tree_from_its_leaves, compute_the_padding_leaf,
  compute_total_weight_of_the_marks_that_count, convert_expires_date_text_to_unix_seconds_of_midnight_utc, convert_mark_to_the_numbers_the_circuit_reads,
  convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit, mark_is_owned_by_the_holder_of_this_secret, parse_one_reputation_mark_from_a_json_value_strictly,
  parse_published_marks_list_text, render_one_reputation_mark_as_a_json_object, build_the_leaves_of_a_marks_tree_with_padding,
  compute_the_largest_refuse_at_that_the_circuit_accepts, decide_which_list_a_reason_belongs_to, mark_counts_at_this_moment,
  render_published_marks_list_text } from "../javascript/src/core/reputation_marks_and_published_marks_lists.mjs";
import {
  mark_is_signed_by_one_of_the_issuers_public_keys, parse_one_withdrawal_from_a_json_value_strictly, sign_reputation_mark_of_one_visit_as_a_json_object,
  sign_withdrawal_of_one_mark_as_a_json_object, withdrawal_is_signed_by_one_of_the_issuers_public_keys } from "../javascript/src/core/mark_signatures_and_issuer_key_directories.mjs";
import { SingleUseChallengeRegistryHeldInProcessMemory } from "../javascript/src/core/single_use_challenge_registry.mjs";
import { trust_signed_marks_root } from "../javascript/src/core/signed_marks_root_records.mjs";
import { trust_signed_list_roots } from "../javascript/src/core/signed_root_records.mjs";
import { shut_down_the_worker_threads_that_snarkjs_keeps_for_proving } from "../javascript/src/engines/snarkjs_groth16_engines.mjs";
import {
  create_invisible_reputation_presentation, trust_signed_marks_roots, verify_invisible_reputation_presentation } from "../javascript/src/index.mjs";

function describe_failure(problem) {
  return { ok: false, error_name: problem && problem.name ? problem.name : "Error", reason_code: problem && problem.reason_code ? problem.reason_code : null,
           message: String(problem && problem.message ? problem.message : problem).slice(0, 400) };
}

function make_the_state_of_one_scenario(request) {
  return { request, servers_by_name: new Map() };
}

function get_or_create_the_server_named(state, server_name) {
  if (!state.servers_by_name.has(server_name)) { state.servers_by_name.set(server_name, { challenge_registry: new SingleUseChallengeRegistryHeldInProcessMemory() }); }
  return state.servers_by_name.get(server_name);
}

function trusted_list_roots_for_one_step(state, step) {
  const records = step.trusted_signed_list_root_records === undefined ? state.request.trusted_signed_list_root_records : step.trusted_signed_list_root_records;
  return trust_signed_list_roots(records, state.request.trusted_list_publisher_public_keys_hexadecimal);
}

function trusted_marks_roots_for_one_step(state, step) {
  const records = step.trusted_signed_marks_root_records === undefined ? state.request.trusted_signed_marks_root_records : step.trusted_signed_marks_root_records;
  return trust_signed_marks_roots(records, state.request.trusted_mark_publisher_public_keys_hexadecimal);
}

async function run_the_create_step(step) {
  const options = { ...step.options };
  options.secret_scalar = BigInt(options.secret_scalar_decimal_text);
  delete options.secret_scalar_decimal_text;
  const started = performance.now();
  const presentation = await create_invisible_reputation_presentation(options);
  return { ok: true, presentation, seconds: (performance.now() - started) / 1000 };
}

async function verify_one_presentation_on_one_server(state, step, presentation, options) {
  const server = get_or_create_the_server_named(state, step.server);
  return verify_invisible_reputation_presentation({
    ...options, presentation, trusted_signed_list_roots: trusted_list_roots_for_one_step(state, step), trusted_signed_marks_roots: trusted_marks_roots_for_one_step(state, step),
    challenge_registry: server.challenge_registry });
}

function describe_marks_list_facts(step) {
  const marks_list = parse_published_marks_list_text(step.marks_text);
  const numbers_of_the_marks = marks_list.marks.map((mark) => convert_mark_to_the_numbers_the_circuit_reads(mark));
  const leaves = build_the_leaves_of_a_marks_tree_with_padding(marks_list.marks, step.marks_tree_depth);
  const facts = {
    marks_root: encode_field_element_as_wire_text(compute_root_of_a_complete_marks_tree_from_its_leaves(leaves, step.marks_tree_depth)),
    leaves: leaves.map((leaf) => encode_field_element_as_wire_text(leaf)), padding_leaf: encode_field_element_as_wire_text(compute_the_padding_leaf()),
    mark_digests: marks_list.marks.map((mark) => compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text(mark)),
    numbers_of_the_marks: numbers_of_the_marks.map((numbers) => [numbers.scope_field_element, numbers.challenge_field_element, numbers.ticket_field_element, numbers.issuer_field_element, numbers.weight]
      .map((value) => encode_field_element_as_wire_text(value))),
    leaves_of_the_numbers: numbers_of_the_marks.map((numbers) => encode_field_element_as_wire_text(compute_leaf_of_the_numbers_of_a_mark(numbers))) };
  if (step.trusted_issuers !== undefined) {
    facts.issuer_numbers = convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit(step.trusted_issuers).map((value) => encode_field_element_as_wire_text(value));
  }
  if (step.secret_scalar_decimal_text !== undefined) {
    const secret = BigInt(step.secret_scalar_decimal_text);
    facts.digests_of_the_agents_own_marks = marks_list.marks.filter((_mark, index) => mark_is_owned_by_the_holder_of_this_secret(numbers_of_the_marks[index], secret))
      .map((mark) => compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text(mark));
    if (step.trusted_issuers !== undefined) {
      const padded_issuer_numbers = convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit(step.trusted_issuers);
      facts.total_weight_that_counts = compute_total_weight_of_the_marks_that_count(numbers_of_the_marks, secret, padded_issuer_numbers).toString();
    }
  }
  return facts;
}

async function run_the_step(state, step) {
  if (step.action === "create") { return run_the_create_step(step); }
  if (step.action === "verify") { return { ok: true, result: await verify_one_presentation_on_one_server(state, step, step.presentation, step.options) }; }
  if (step.action === "verify_all_at_once") {
    const results = await Promise.all(step.cases.map(async (one_case) => ({ name: one_case.name, result: await verify_one_presentation_on_one_server(state, step, one_case.presentation, one_case.options) })));
    return { ok: true, results };
  }
  if (step.action === "marks_list_facts") { return { ok: true, ...describe_marks_list_facts(step) }; }
  if (step.action === "parse_mark") { return { ok: true, mark_as_rendered: render_one_reputation_mark_as_a_json_object(parse_one_reputation_mark_from_a_json_value_strictly(step.mark)) }; }
  if (step.action === "sign_mark") { return { ok: true, mark: sign_reputation_mark_of_one_visit_as_a_json_object(step.issuer_private_key_pem, step.fields) }; }
  if (step.action === "check_mark_signature") {
    const mark = parse_one_reputation_mark_from_a_json_value_strictly(step.mark);
    return { ok: true, signature_verifies: mark_is_signed_by_one_of_the_issuers_public_keys(mark, step.issuer_public_jwks), mark_digest: compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text(mark) };
  }
  if (step.action === "sign_withdrawal") {
    return { ok: true, withdrawal: sign_withdrawal_of_one_mark_as_a_json_object(step.issuer_private_key_pem, parse_one_reputation_mark_from_a_json_value_strictly(step.mark), step.withdrawn_at_unix_seconds) };
  }
  if (step.action === "check_withdrawal_signature") {
    return { ok: true, signature_verifies: withdrawal_is_signed_by_one_of_the_issuers_public_keys(parse_one_withdrawal_from_a_json_value_strictly(step.withdrawal), step.issuer_public_jwks) };
  }
  if (step.action === "trust_marks_root") {
    const trusted = trust_signed_marks_root(step.record, step.trusted_keys);
    return { ok: true, list_name: trusted.list_name, list_version: trusted.list_version, mark_count: trusted.mark_count, issued_at: trusted.issued_at, tree_depth: trusted.tree_depth,
             root: encode_field_element_as_wire_text(trusted.root) };
  }
  if (step.action === "expires_to_unix") { return { ok: true, unix_seconds: convert_expires_date_text_to_unix_seconds_of_midnight_utc(step.expires_date_text) }; }
  if (step.action === "mark_counts_at") { return { ok: true, counts: mark_counts_at_this_moment(parse_one_reputation_mark_from_a_json_value_strictly(step.mark), step.now_unix_seconds) }; }
  if (step.action === "list_kind_of_reason") { return { ok: true, list_kind: decide_which_list_a_reason_belongs_to(step.reason) }; }
  if (step.action === "render_marks_list") { return { ok: true, rendered_text: render_published_marks_list_text(parse_published_marks_list_text(step.marks_text)) }; }
  if (step.action === "largest_refuse_at") { return { ok: true, largest_refuse_at: compute_the_largest_refuse_at_that_the_circuit_accepts(step.marks_tree_depth) }; }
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
