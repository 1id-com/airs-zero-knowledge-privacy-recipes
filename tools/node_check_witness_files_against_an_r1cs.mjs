// Development tool (not part of the released library): asks snarkjs -- an implementation that is independent of tools/r1cs_wire_probe.py -- whether each given witness file
// satisfies a constraint file. Used by gate C2.8 as the cross-method oracle for the probe's own arithmetic.
//
// Protocol: ONE JSON request on standard input, ONE JSON reply on standard output.
//   request: { "r1cs_path": "...", "witness_paths": ["...wtns", ...] }
//   reply  : { "ok": true, "results": [ { "witness_path": "...", "snarkjs_says_the_witness_satisfies_every_constraint": true | false } , ... ] }
// snarkjs reports a violated constraint through its logger and by returning false; its messages are collected and dropped (they can quote witness values).
import { readFileSync } from "node:fs";
import * as snarkjs from "snarkjs";

async function main() {
  const request = JSON.parse(readFileSync(0, "utf8"));
  const logger_that_keeps_quiet = { debug() {}, info() {}, warn() {}, error() {} };
  const results = [];
  for (const witness_path of request.witness_paths) {
    let satisfied = false;
    try {
      satisfied = (await snarkjs.wtns.check(request.r1cs_path, witness_path, logger_that_keeps_quiet)) === true;
    } catch (problem) {
      satisfied = false;
    }
    results.push({ witness_path, snarkjs_says_the_witness_satisfies_every_constraint: satisfied });
  }
  // Exit only once Node has handed ALL of the reply over (see tools/node_witness_batch_for_circuit_gates.mjs).
  await new Promise((resolve_when_written) => { process.stdout.write(JSON.stringify({ ok: true, results }), resolve_when_written); });
}

await main();
process.exit(0);
