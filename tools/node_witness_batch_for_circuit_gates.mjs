// Development tool (not part of the released library): computes the witness of a compiled circuit for many inputs and returns the PUBLIC signals of each, so that a gate can compare
// them with an independent computation of the relation (gate C2.1). An input that the circuit refuses (a failed assertion, a missing signal) is reported as a refusal.
//
// Protocol: ONE JSON request on standard input, ONE JSON reply on standard output.
//   request: { "wasm_path": "...", "number_of_public_signals": 4, "inputs": [ {...circuit input...}, ... ] }
//   reply  : { "ok": true, "outcomes": [ { "ok": true, "public_signals": ["...", ...] } | { "ok": false, "error_message": "..." }, ... ] }
//   optional request member "return_all_wires": true adds "all_wires": ["1", "...", ...] (the whole witness, one decimal text per wire, wire 0 first) to each successful outcome (gate C2.8).
// Test data only: the inputs may hold test secrets. Nothing is written to disk (the witness is kept in memory).
import { readFileSync } from "node:fs";
import * as snarkjs from "snarkjs";

function scrub_long_numbers(text) {
  return String(text).replace(/[0-9]{8,}/g, "<number>").slice(0, 300);
}

async function main() {
  const request = JSON.parse(readFileSync(0, "utf8"));
  const outcomes = [];
  for (const circuit_input of request.inputs) {
    const witness_kept_in_memory = { type: "mem" };
    try {
      await snarkjs.wtns.calculate(circuit_input, request.wasm_path, witness_kept_in_memory);
      const witness = await snarkjs.wtns.exportJson(witness_kept_in_memory);
      const outcome = { ok: true, public_signals: witness.slice(1, 1 + request.number_of_public_signals).map((value) => String(value)) };
      if (request.return_all_wires === true) { outcome.all_wires = witness.map((value) => String(value)); }
      outcomes.push(outcome);
    } catch (problem) {
      outcomes.push({ ok: false, error_message: scrub_long_numbers(problem && problem.message ? problem.message : problem) });
    }
  }
  // The reply can be large (hundreds of cases) and a pipe takes it in pieces: exit only once Node has handed ALL of it over, or the reader sees a truncated text.
  await new Promise((resolve_when_written) => { process.stdout.write(JSON.stringify({ ok: true, outcomes }), resolve_when_written); });
}

await main();
process.exit(0);
