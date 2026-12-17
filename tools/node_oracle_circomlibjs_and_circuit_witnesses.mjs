// Development oracle (NOT part of the released library): independent trusted software used only by gate tests.
//
// Reads ONE JSON request from standard input and writes ONE JSON reply to standard output. Commands:
//   {"command":"poseidon_three_implementations","vectors":[["1","2"],...],"builds":["wasm","reference","optimized"]}
//       -> {"wasm":[...],"reference":[...],"optimized":[...]}   decimal strings; circomlibjs 0.1.7's three Poseidon builds.
//       "builds" is optional (default: all three); a build that was not requested is returned as an empty list. The reference build is slow
//       (about 10 ms per hash), so large batches should ask for ["wasm"] only.
//   {"command":"babyjub_constants"}
//       -> circomlibjs Baby Jubjub constants (A, D, Base8, order, subOrder, p)
//   {"command":"babyjub_multiply_base8","scalars":["..."]}
//       -> {"points":[["x","y"],...]}   mulPointEscalar(Base8, scalar) with the scalar used exactly as given (no reduction)
//   {"command":"babyjub_add_points","pairs":[[["x1","y1"],["x2","y2"]],...]}
//       -> {"points":[["x","y"],...]}
//   {"command":"babyjub_multiply_points","items":[{"point":["x","y"],"scalar":"..."},...]}
//       -> {"points":[["x","y"],...]}   mulPointEscalar(point, scalar) for ANY point and the scalar used exactly as given (no reduction): the arithmetic of R5's shared point r * pk (gate C5.1)
//   {"command":"circuit_witness_prefix","wasm_path":"...","inputs":[{...},...],"prefix_length":N}
//       -> {"results":[{"ok":true,"witness_prefix":["1","..."]} | {"ok":false,"error":"..."}]}
//          Runs the compiled circuit's own witness calculator; a failed circuit assertion gives ok:false (used by negative tests).
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { buildPoseidon, buildPoseidonReference, buildPoseidonOpt, buildBabyjub } from "circomlibjs";

function read_all_standard_input_as_text() {
  return fs.readFileSync(0, "utf8");
}

function field_element_to_decimal_string(field, element) {
  return field.toObject(element).toString();
}

async function handle_poseidon_three_implementations(request) {
  const requested_builds = request.builds === undefined ? ["wasm", "reference", "optimized"] : request.builds;
  const wasm_poseidon = requested_builds.includes("wasm") ? await buildPoseidon() : null;
  const reference_poseidon = requested_builds.includes("reference") ? await buildPoseidonReference() : null;
  const optimized_poseidon = requested_builds.includes("optimized") ? await buildPoseidonOpt() : null;
  const wasm = [];
  const reference = [];
  const optimized = [];
  for (const vector of request.vectors) {
    const inputs = vector.map((decimal_text) => { return BigInt(decimal_text); });
    if (wasm_poseidon !== null) { wasm.push(field_element_to_decimal_string(wasm_poseidon.F, wasm_poseidon(inputs))); }
    if (reference_poseidon !== null) { reference.push(field_element_to_decimal_string(reference_poseidon.F, reference_poseidon(inputs))); }
    if (optimized_poseidon !== null) { optimized.push(field_element_to_decimal_string(optimized_poseidon.F, optimized_poseidon(inputs))); }
  }
  return { wasm, reference, optimized };
}

async function handle_babyjub_constants() {
  const baby_jub = await buildBabyjub();
  const F = baby_jub.F;
  return {
    A: field_element_to_decimal_string(F, baby_jub.A),
    D: field_element_to_decimal_string(F, baby_jub.D),
    Base8: baby_jub.Base8.map((coordinate) => { return field_element_to_decimal_string(F, coordinate); }),
    Generator: baby_jub.Generator.map((coordinate) => { return field_element_to_decimal_string(F, coordinate); }),
    order: baby_jub.order.toString(),
    subOrder: baby_jub.subOrder.toString(),
    p: baby_jub.p.toString()
  };
}

async function handle_babyjub_multiply_base8(request) {
  const baby_jub = await buildBabyjub();
  const F = baby_jub.F;
  const points = request.scalars.map((decimal_text) => {
    const point = baby_jub.mulPointEscalar(baby_jub.Base8, BigInt(decimal_text));
    return [field_element_to_decimal_string(F, point[0]), field_element_to_decimal_string(F, point[1])];
  });
  return { points };
}

async function handle_babyjub_multiply_points(request) {
  const baby_jub = await buildBabyjub();
  const F = baby_jub.F;
  const points = request.items.map((item) => {
    const product = baby_jub.mulPointEscalar([F.e(item.point[0]), F.e(item.point[1])], BigInt(item.scalar));
    return [field_element_to_decimal_string(F, product[0]), field_element_to_decimal_string(F, product[1])];
  });
  return { points };
}

async function handle_babyjub_add_points(request) {
  const baby_jub = await buildBabyjub();
  const F = baby_jub.F;
  const points = request.pairs.map((pair) => {
    const first = [F.e(pair[0][0]), F.e(pair[0][1])];
    const second = [F.e(pair[1][0]), F.e(pair[1][1])];
    const sum = baby_jub.addPoint(first, second);
    return [field_element_to_decimal_string(F, sum[0]), field_element_to_decimal_string(F, sum[1])];
  });
  return { points };
}

async function handle_circuit_witness_prefix(request) {
  const require_from_this_file = createRequire(import.meta.url);
  const circuit_directory = path.dirname(request.wasm_path);
  // circom2 writes witness_calculator.js next to the .wasm; the build directory has its own package.json
  // declaring commonjs, so require() may load it.
  const witness_calculator_builder = require_from_this_file(path.join(circuit_directory, "witness_calculator.js"));
  const wasm_bytes = fs.readFileSync(request.wasm_path);
  const witness_calculator = await witness_calculator_builder(wasm_bytes);
  const results = [];
  for (const input of request.inputs) {
    try {
      const witness = await witness_calculator.calculateWitness(input, 0);
      results.push({ ok: true, witness_prefix: witness.slice(0, request.prefix_length).map((value) => { return value.toString(); }) });
    } catch (error) {
      results.push({ ok: false, error: String(error && error.message ? error.message : error).slice(0, 300) });
    }
  }
  return { results };
}

async function main() {
  const request = JSON.parse(read_all_standard_input_as_text());
  let reply;
  if (request.command === "poseidon_three_implementations") {
    reply = await handle_poseidon_three_implementations(request);
  } else if (request.command === "babyjub_constants") {
    reply = await handle_babyjub_constants();
  } else if (request.command === "babyjub_multiply_base8") {
    reply = await handle_babyjub_multiply_base8(request);
  } else if (request.command === "babyjub_add_points") {
    reply = await handle_babyjub_add_points(request);
  } else if (request.command === "babyjub_multiply_points") {
    reply = await handle_babyjub_multiply_points(request);
  } else if (request.command === "circuit_witness_prefix") {
    reply = await handle_circuit_witness_prefix(request);
  } else {
    throw new Error("unknown oracle command: " + request.command);
  }
  // Wait until the whole reply has been handed to the pipe: main() is followed by process.exit(0), which cuts off a reply that is still waiting in the pipe when it is large
  // (found by gate C5.1 check 5: the reply to a request with many (point, scalar) pairs arrived cut off at 8,137 characters and could not be parsed).
  await new Promise((resolve_when_the_reply_has_been_written) => { process.stdout.write(JSON.stringify(reply), resolve_when_the_reply_has_been_written); });
}

main().then(() => { process.exit(0); }).catch((error) => {
  process.stderr.write("oracle failure: " + (error && error.stack ? error.stack : error) + "\n");
  process.exit(1);
});
