// The Groth16 proof engines of the JavaScript library, behind two small interfaces of our own (DECISIONS F2, F13): nothing outside this file imports snarkjs.
//
//   verification engine: async verify_groth16_proof_given_in_snarkjs_json_form(verification_key, proof, public_signals_as_decimal_strings)
//                        -> { proof_is_valid_for_this_verification_key_and_these_public_signals: boolean, reason_for_rejection_or_none_when_valid: string | null }
//   generation engine:   async generate_groth16_proof_from_circuit_input({ compiled_witness_calculator_wasm_path, proving_key_zkey_path }, circuit_input)
//                        -> { proof_in_snarkjs_json_form, public_signals_as_decimal_strings }   (throws ProofGenerationRefused)
//
// snarkjs is the Phase A engine (pinned in package.json); it is also the upstream oracle that the Python verifier is checked against (gate C2.3).
// The secret circuit input is passed to snarkjs in memory only: nothing is written to disk and nothing is put in an error message
// (messages are scrubbed of long numbers, because snarkjs and Node may quote input values).

let snarkjs_module_promise = null;

function load_snarkjs_module_once() {
  if (snarkjs_module_promise === null) { snarkjs_module_promise = import("snarkjs"); }
  return snarkjs_module_promise;
}

// snarkjs builds the BN254 curve (a WebAssembly module and a pool of worker threads) inside every call that finds none yet. Many calls that START TOGETHER in a cold process would each
// build one and exhaust memory: observed with 50 simultaneous verifications as "Fatal javascript OOM in MemoryChunk allocation failed during deserialization" (gate C2.5). A relying
// party that receives a burst of presentations right after it starts is exactly that case, so the first call builds the curve alone and the others wait for it.
let curve_construction_chain_promise = Promise.resolve();

async function make_sure_the_bn254_curve_is_built_by_exactly_one_caller(snarkjs) {
  if (globalThis.curve_bn128) { return; }
  curve_construction_chain_promise = curve_construction_chain_promise.catch(() => {}).then(async () => {
    if (!globalThis.curve_bn128) { await snarkjs.curves.getCurveFromName("bn128"); }
  });
  await curve_construction_chain_promise;
}

export function scrub_possible_secret_digits_from_text(text) {
  return String(text).replace(/[0-9]{8,}/g, "<number>").replace(/[0-9a-fA-F]{16,}/g, "<hex>").slice(0, 400);
}

export class ProofGenerationRefused extends Error {
  constructor(error_kind, safe_message) {
    super(`${error_kind}: ${safe_message}`);
    this.name = "ProofGenerationRefused";
    this.error_kind = error_kind;
    this.safe_message = safe_message;
  }
}

export class SnarkjsGroth16ProofVerificationEngine {
  async verify_groth16_proof_given_in_snarkjs_json_form(verification_key, proof, public_signals_as_decimal_strings) {
    const snarkjs = await load_snarkjs_module_once();
    let verdict_of_snarkjs;
    try {
      await make_sure_the_bn254_curve_is_built_by_exactly_one_caller(snarkjs);
      verdict_of_snarkjs = await snarkjs.groth16.verify(verification_key, public_signals_as_decimal_strings, proof);
    } catch (problem) {
      return { proof_is_valid_for_this_verification_key_and_these_public_signals: false, reason_for_rejection_or_none_when_valid: "snarkjs refused the input: " + scrub_possible_secret_digits_from_text(problem && problem.message) };
    }
    if (verdict_of_snarkjs === true) { return { proof_is_valid_for_this_verification_key_and_these_public_signals: true, reason_for_rejection_or_none_when_valid: null }; }
    return { proof_is_valid_for_this_verification_key_and_these_public_signals: false, reason_for_rejection_or_none_when_valid: "the pairing check of snarkjs failed" };
  }
}

export class SnarkjsGroth16ProofGenerationEngineInThisProcess {
  constructor({ single_thread = false } = {}) {
    this._single_thread = single_thread === true;
  }

  async generate_groth16_proof_from_circuit_input(circuit_artifact_paths, circuit_input) {
    const snarkjs = await load_snarkjs_module_once();
    // Two stages so that the error kind is exact: first the witness (fails when the circuit refuses the input or a signal is missing), then the proof.
    const witness_kept_in_memory = { type: "mem" };
    try {
      await snarkjs.wtns.calculate(circuit_input, circuit_artifact_paths.compiled_witness_calculator_wasm_path, witness_kept_in_memory);
    } catch (problem) {
      throw new ProofGenerationRefused("witness_calculation_failed", scrub_possible_secret_digits_from_text(problem && problem.message ? problem.message : problem));
    }
    let proof_and_public_signals;
    try {
      if (!this._single_thread) { await make_sure_the_bn254_curve_is_built_by_exactly_one_caller(snarkjs); }
      proof_and_public_signals = await snarkjs.groth16.prove(circuit_artifact_paths.proving_key_zkey_path, witness_kept_in_memory, undefined, { singleThread: this._single_thread });
    } catch (problem) {
      throw new ProofGenerationRefused("proof_generation_failed", scrub_possible_secret_digits_from_text(problem && problem.message ? problem.message : problem));
    }
    return { proof_in_snarkjs_json_form: proof_and_public_signals.proof, public_signals_as_decimal_strings: proof_and_public_signals.publicSignals };
  }
}

export async function shut_down_the_worker_threads_that_snarkjs_keeps_for_proving() {
  // snarkjs (through ffjavascript) keeps a pool of worker threads for the BN254 curve after the first proof; a short-lived script that wants Node to exit by itself calls this
  // once it has made its last proof. A long-running service does not need it.
  const curve_that_holds_the_worker_threads = globalThis.curve_bn128;
  if (curve_that_holds_the_worker_threads && typeof curve_that_holds_the_worker_threads.terminate === "function") { await curve_that_holds_the_worker_threads.terminate(); }
}
