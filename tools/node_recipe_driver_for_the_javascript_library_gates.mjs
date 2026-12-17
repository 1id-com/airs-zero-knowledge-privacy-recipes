// Development tool (not part of the released library): lets a Python gate drive the JavaScript recipe functions of R1, R2 and R3 through the REAL public functions of the
// library (the gate never re-implements anything of the component under test).
//
// Protocol: ONE JSON request on standard input, ONE JSON reply on standard output. Test data only: the request may hold a test world's secrets.
//   { "command": "create_presentation", "recipe": "<recipe name>", "options": { ...the options of the recipe's create function, with "secret_scalar_decimal_text" for the secret... },
//     "use_single_thread_prover": false }
//     -> { "ok": true, "presentation": {...}, "seconds": 1.2 }   or   { "ok": false, "error_name": "...", "reason_code": "...", "message": "..." }
//   { "command": "verify_presentations", "recipe": "<recipe name>", "trusted_signed_list_root_records": [...], "trusted_publisher_public_keys_hexadecimal": [...],
//     "pass_the_records_unverified_as_the_trusted_roots": false, "options": { ...the options of the verify function except the presentation, the challenge and the roots... },
//     "cases": [ { "name": "...", "presentation": ..., "expected_challenge": "0x...", "options_override": { ...options that differ for this case only, for example the campaign it is shown for... } }, ... ],
//     "run_all_cases_at_the_same_time": false, "use_one_registry_for_all_cases": true }
//     -> { "ok": true, "results": [ { "name": "...", "result": { is_valid, reason_for_rejection, nickname? }, "seconds": 0.3 }, ... ] }
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { SingleUseChallengeRegistryHeldInProcessMemory } from "../javascript/src/core/single_use_challenge_registry.mjs";
import { trust_signed_list_roots } from "../javascript/src/core/signed_root_records.mjs";
import { SnarkjsGroth16ProofGenerationEngineInThisProcess, shut_down_the_worker_threads_that_snarkjs_keeps_for_proving } from "../javascript/src/engines/snarkjs_groth16_engines.mjs";
import * as recipe_one from "../recipes/r1-scoped-nickname-presentation/javascript/scoped_nickname_presentation.mjs";
import * as recipe_two from "../recipes/r2-list-membership-property-proof/javascript/list_membership_property_proof.mjs";
import * as recipe_three from "../recipes/r3-one-participation-per-hardware-unit/javascript/one_participation_per_hardware_unit.mjs";

const RECIPES_BY_NAME = {
  "scoped-nickname-presentation": { create: recipe_one.create_scoped_nickname_presentation, verify: recipe_one.verify_scoped_nickname_presentation },
  "list-membership-property-proof": { create: recipe_two.create_list_membership_property_presentation, verify: recipe_two.verify_list_membership_property_presentation },
  "one-participation-per-hardware-unit": { create: recipe_three.create_one_participation_presentation, verify: recipe_three.verify_one_participation_presentation }
};

function write_reply_and_stop(reply) {
  process.stdout.write(JSON.stringify(reply));
}

function describe_failure(problem) {
  return { ok: false, error_name: problem && problem.name ? problem.name : "Error", reason_code: problem && problem.reason_code ? problem.reason_code : null, message: String(problem && problem.message ? problem.message : problem).slice(0, 400) };
}

async function create_presentation(request) {
  const recipe = RECIPES_BY_NAME[request.recipe];
  const options = { ...request.options };
  // `secret_scalar_javascript_type_for_the_test` lets a gate hand the prover a secret of a WRONG JavaScript type (bigint is the only right one) to prove that it is refused.
  const secret_text = options.secret_scalar_decimal_text;
  const secret_type_for_the_test = options.secret_scalar_javascript_type_for_the_test === undefined ? "bigint" : options.secret_scalar_javascript_type_for_the_test;
  if (secret_type_for_the_test === "bigint") { options.secret_scalar = BigInt(secret_text); }
  else if (secret_type_for_the_test === "number") { options.secret_scalar = Number(secret_text); }
  else if (secret_type_for_the_test === "string") { options.secret_scalar = secret_text; }
  else if (secret_type_for_the_test === "null") { options.secret_scalar = null; }
  else if (secret_type_for_the_test === "undefined") { options.secret_scalar = undefined; }
  else { throw new RangeError("unknown secret_scalar_javascript_type_for_the_test"); }
  delete options.secret_scalar_decimal_text;
  delete options.secret_scalar_javascript_type_for_the_test;
  if (request.use_single_thread_prover === true) { options.groth16_proof_generation_engine = new SnarkjsGroth16ProofGenerationEngineInThisProcess({ single_thread: true }); }
  const started = performance.now();
  const presentation = await recipe.create(options);
  return { ok: true, presentation, seconds: (performance.now() - started) / 1000 };
}

async function verify_presentations(request) {
  const recipe = RECIPES_BY_NAME[request.recipe];
  const trusted_signed_list_roots = request.pass_the_records_unverified_as_the_trusted_roots === true
    ? request.trusted_signed_list_root_records : trust_signed_list_roots(request.trusted_signed_list_root_records, request.trusted_publisher_public_keys_hexadecimal);
  const shared_registry = new SingleUseChallengeRegistryHeldInProcessMemory();
  const shared_participation_registry = request.options.use_a_participation_registry === true ? new recipe_three.ParticipationRegistryHeldInProcessMemory() : undefined;
  async function verify_one_case(one_case) {
    const options = { ...request.options, ...(one_case.options_override || {}), presentation: one_case.presentation, expected_challenge: one_case.expected_challenge, trusted_signed_list_roots };
    delete options.use_a_participation_registry;
    options.challenge_registry = request.use_one_registry_for_all_cases === false ? new SingleUseChallengeRegistryHeldInProcessMemory() : shared_registry;
    if (shared_participation_registry !== undefined) { options.participation_registry = shared_participation_registry; }
    const started = performance.now();
    const result = await recipe.verify(options);
    return { name: one_case.name, result, seconds: (performance.now() - started) / 1000 };
  }
  const results = request.run_all_cases_at_the_same_time === true
    ? await Promise.all(request.cases.map((one_case) => verify_one_case(one_case)))
    : await (async () => { const sequential_results = []; for (const one_case of request.cases) { sequential_results.push(await verify_one_case(one_case)); } return sequential_results; })();
  return { ok: true, results };
}

async function main() {
  let request;
  try {
    request = JSON.parse(readFileSync(0, "utf8"));
  } catch (problem) {
    write_reply_and_stop({ ok: false, error_name: "RequestNotJson", reason_code: null, message: "the request on standard input is not valid JSON" });
    return;
  }
  try {
    if (!Object.prototype.hasOwnProperty.call(RECIPES_BY_NAME, request.recipe)) { throw new RangeError("unknown recipe in the request"); }
    if (request.command === "create_presentation") { write_reply_and_stop(await create_presentation(request)); }
    else if (request.command === "verify_presentations") { write_reply_and_stop(await verify_presentations(request)); }
    else { throw new RangeError("unknown command in the request"); }
  } catch (problem) {
    write_reply_and_stop(describe_failure(problem));
  } finally {
    await shut_down_the_worker_threads_that_snarkjs_keeps_for_proving();
  }
}

await main();
