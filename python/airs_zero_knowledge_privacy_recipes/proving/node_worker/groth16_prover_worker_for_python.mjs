// Groth16 prover worker used by the Python reference implementation (it proves through snarkjs; verifying is pure Python).
//
// Protocol: ONE JSON request on standard input, ONE JSON reply on standard output, then exit. Exit code 0 when a proof was made,
// 2 for any refusal. Nothing secret is ever taken from the command line or the environment: the whole request, including the
// private circuit input, arrives on standard input only, and the proof is made in memory (nothing is written to disk).
//
//   request: {"snarkjs_package_directory": "...", "wasm_path": "...", "zkey_path": "...", "circuit_input": {...}, "single_thread": false}
//   reply  : {"ok": true, "proof": {...}, "public_signals": ["...", ...]}
//            {"ok": false, "error_kind": "<fixed word>", "error_message": "<text without long numbers>"}
//
// Error messages are scrubbed: Node quotes part of unparsable JSON in its error text, and circuits may mention values, so every
// run of 8 or more digits and every run of 16 or more hexadecimal characters is replaced before a message leaves this process.
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

function scrub_possible_secret_digits_from_text(text) {
  return String(text).replace(/[0-9]{8,}/g, "<number>").replace(/[0-9a-fA-F]{16,}/g, "<hex>").slice(0, 400);
}

function refuse_and_exit(error_kind, error_message) {
  process.stdout.write(JSON.stringify({ ok: false, error_kind, error_message: scrub_possible_secret_digits_from_text(error_message) }));
  process.exit(2);
}

async function main() {
  let request;
  try {
    request = JSON.parse(fs.readFileSync(0, "utf8"));
  } catch (error) {
    refuse_and_exit("request_not_valid_json", "the request on standard input is not valid JSON");
  }
  for (const field_name of ["snarkjs_package_directory", "wasm_path", "zkey_path", "circuit_input"]) {
    if (request === null || typeof request !== "object" || !(field_name in request)) {
      refuse_and_exit("request_missing_field", "the request lacks the field " + field_name);
    }
  }
  for (const file_path of [request.wasm_path, request.zkey_path]) {
    if (!fs.existsSync(file_path)) {
      refuse_and_exit("circuit_file_not_found", "circuit artifact not found: " + file_path);
    }
  }
  let snarkjs;
  try {
    const snarkjs_entry_point = path.join(request.snarkjs_package_directory, "main.js");
    snarkjs = await import(pathToFileURL(snarkjs_entry_point).href);
  } catch (error) {
    refuse_and_exit("snarkjs_not_found", "snarkjs could not be loaded from " + request.snarkjs_package_directory);
  }
  // Two stages so that the error kind is exact: first the witness (fails when the circuit refuses the input or a signal is missing),
  // then the proof. This is what snarkjs.groth16.fullProve does internally, with the witness kept in memory ({ type: "mem" }).
  const witness_kept_in_memory = { type: "mem" };
  try {
    await snarkjs.wtns.calculate(request.circuit_input, request.wasm_path, witness_kept_in_memory);
  } catch (error) {
    refuse_and_exit("witness_calculation_failed", String(error && error.message ? error.message : error));
  }
  let proof_and_public_signals;
  try {
    proof_and_public_signals = await snarkjs.groth16.prove(request.zkey_path, witness_kept_in_memory, undefined, { singleThread: request.single_thread === true });
  } catch (error) {
    refuse_and_exit("proof_generation_failed", String(error && error.message ? error.message : error));
  }
  process.stdout.write(JSON.stringify({ ok: true, proof: proof_and_public_signals.proof, public_signals: proof_and_public_signals.publicSignals }));
  process.exit(0);
}

main().catch(() => { refuse_and_exit("proof_generation_failed", "unexpected failure in the prover worker"); });
