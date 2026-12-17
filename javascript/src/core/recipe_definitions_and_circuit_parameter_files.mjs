// Which circuit and which bundled parameter files each recipe uses (spec/recipes_circuits_and_presentation_formats.json), and where those files are.
// Mirror of the Python module of the same name. Parameter files live in `parameters/<parameters_directory>/` of the repository or package root (two directories above
// javascript/src/core/.. as for spec/), or in the directory named by the environment variable AIRS_ZKPR_PARAMETERS_DIRECTORY (which wins). They are
// `<circuit_name>.wasm`, `<circuit_name>.zkey` and `verification_key.json` (see tools/build_circuit_parameters.py and the PROVENANCE.md next to them).
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { load_specification_json_file } from "./specification_files_locator.mjs";

export const ENVIRONMENT_VARIABLE_THAT_OVERRIDES_THE_PARAMETERS_DIRECTORY = "AIRS_ZKPR_PARAMETERS_DIRECTORY";

const FORMATS_SPECIFICATION = load_specification_json_file("recipes_circuits_and_presentation_formats.json");
export const PRESENTATION_FORMAT_TEXT = FORMATS_SPECIFICATION.presentation_format_text;
export const ALLOWED_CLOCK_SKEW_IN_SECONDS = Number(FORMATS_SPECIFICATION.allowed_clock_skew_in_seconds);
export const BN254_BASE_FIELD_PRIME_Q = BigInt(FORMATS_SPECIFICATION.snarkjs_groth16_proof_shape.base_field_prime_q);
export const MAXIMUM_PROOF_TEXT_LENGTH_IN_CHARACTERS = Number(FORMATS_SPECIFICATION.snarkjs_groth16_proof_shape.maximum_proof_text_length_in_characters);

export function get_recipe_definition(recipe_name) {
  if (!Object.prototype.hasOwnProperty.call(FORMATS_SPECIFICATION.recipes, recipe_name)) { throw new RangeError(`unknown recipe name: ${JSON.stringify(recipe_name)}`); }
  const entry = FORMATS_SPECIFICATION.recipes[recipe_name];
  return Object.freeze({
    recipe_name,
    recipe_number: Number(entry.recipe_number),
    directory_name: entry.directory,
    circuit_name: entry.circuit_name,
    parameters_directory_name: entry.parameters_directory,
    tree_depth: Number(entry.tree_depth),
    // Recipe R8 only (phase 4): the depth of the marks tree of this recipe's circuit (2^marks_tree_depth marks). 0 for every other recipe (the same as the Python module).
    marks_tree_depth: Number(entry.marks_tree_depth ?? 0),
    // The two Level B recipes only (phase 6): "p256" or "rsa_2048", the key type of the hardware key that their circuit checks a signature of. "" for every other recipe (the same as the Python module).
    level_b_hardware_key_type: String(entry.level_b_hardware_key_type ?? ""),
    public_signal_order: Object.freeze([...entry.public_signal_order]),
    presentation_member_names: Object.freeze([...entry.presentation_members])
  });
}

export function list_candidate_parameters_root_directories_in_priority_order() {
  const this_directory = dirname(fileURLToPath(import.meta.url));
  const candidates = [];
  const override = process.env[ENVIRONMENT_VARIABLE_THAT_OVERRIDES_THE_PARAMETERS_DIRECTORY];
  if (override) { candidates.push(resolve(override)); }
  candidates.push(resolve(join(this_directory, "..", "..", "..", "parameters")));
  return candidates;
}

export function find_parameters_directory(parameters_directory_name) {
  for (const root of list_candidate_parameters_root_directories_in_priority_order()) {
    const candidate = join(root, parameters_directory_name);
    if (existsSync(candidate)) { return candidate; }
  }
  throw new Error(`parameter files not found for ${parameters_directory_name}; looked under: ${list_candidate_parameters_root_directories_in_priority_order().join(", ")}`);
}

export function load_bundled_verification_key(recipe_definition) {
  return JSON.parse(readFileSync(join(find_parameters_directory(recipe_definition.parameters_directory_name), "verification_key.json"), "utf8"));
}

export function locate_proving_artifact_paths(recipe_definition) {
  // Returns { compiled_witness_calculator_wasm_path, proving_key_zkey_path }; throws naming the missing file (the proving key is not shipped with every package).
  const directory = find_parameters_directory(recipe_definition.parameters_directory_name);
  const compiled_witness_calculator_wasm_path = join(directory, `${recipe_definition.circuit_name}.wasm`);
  const proving_key_zkey_path = join(directory, `${recipe_definition.circuit_name}.zkey`);
  for (const file_path of [compiled_witness_calculator_wasm_path, proving_key_zkey_path]) {
    if (!existsSync(file_path)) { throw new Error(`parameter file not found: ${file_path}`); }
  }
  return { compiled_witness_calculator_wasm_path, proving_key_zkey_path };
}
