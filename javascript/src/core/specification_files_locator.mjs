// Finds the language-neutral specification files (spec/) both for a development tree and for an installed package.
// Both layouts have spec/ two directories above javascript/src/core/.. (repository root or package root); the environment
// variable AIRS_ZKPR_SPECIFICATION_DIRECTORY overrides the search (used by tests).
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const ENVIRONMENT_VARIABLE_THAT_OVERRIDES_THE_SPECIFICATION_DIRECTORY = "AIRS_ZKPR_SPECIFICATION_DIRECTORY";

export function list_candidate_specification_directories_in_priority_order() {
  const this_directory = dirname(fileURLToPath(import.meta.url));
  const candidates = [];
  const override = process.env[ENVIRONMENT_VARIABLE_THAT_OVERRIDES_THE_SPECIFICATION_DIRECTORY];
  if (override) { candidates.push(resolve(override)); }
  candidates.push(resolve(join(this_directory, "..", "..", "..", "spec")));
  return candidates;
}

export function find_specification_directory() {
  for (const candidate of list_candidate_specification_directories_in_priority_order()) {
    if (existsSync(join(candidate, "poseidon_bn254_parameters.json"))) { return candidate; }
  }
  throw new Error("specification directory not found; looked in: " + list_candidate_specification_directories_in_priority_order().join(", "));
}

export function load_specification_json_file(file_name) {
  return JSON.parse(readFileSync(join(find_specification_directory(), file_name), "utf8"));
}

export function read_specification_file_octets(file_name) {
  return readFileSync(join(find_specification_directory(), file_name));
}
