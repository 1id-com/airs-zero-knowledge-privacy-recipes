// Runs INSIDE a new npm project in which only the INSTALLED tarball of airs-zero-knowledge-privacy-recipes (and the dependencies that npm fetched for it) is present. Used by
// tools/build_the_two_packages_from_a_clean_export_and_install_each_alone.py (`make packages`) and by gate C8.3. The tool copies this file into the new project and runs it there with Node.
//
// What it does, in this order, and reports as ONE JSON document on the last line of its output (everything before that line is progress text):
//   1. says where the package was imported from (it must be inside node_modules of this project, never the repository) and what the project directory holds (nothing may be written);
//   2. imports EVERY .mjs file of the package's library and of its recipes while guards are active that make a write to a file, a new directory, a started process or a network
//      connection throw and be recorded (a module with a side effect at import is a finding);
//   3. reads the public surface through the package's `exports` entry: the exported names, the options that `verify_scoped_nickname_presentation` reads and the keys of its result (RC-07);
//   4. runs the presentation vectors of R1, R2 and R8 that are bundled in the package (vectors/) through the package's own public functions and compares each verdict, member by member,
//      with the `expected` object of the case (the vector file is the oracle).
// It contains no cryptography of its own. The gate reads the JSON and decides whether the findings are acceptable.
import childProcess from "node:child_process";
import dns from "node:dns";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { syncBuiltinESMExports } from "node:module";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const NAME_OF_THE_PACKAGE = "airs-zero-knowledge-privacy-recipes";
// [vector file name, recipe directory, public verify function name]
const VECTOR_FILES_THAT_ARE_RUN = [
  ["r1-scoped-nickname-presentation.json", "r1-scoped-nickname-presentation", "verify_scoped_nickname_presentation"],
  ["r2-list-membership-property-proof.json", "r2-list-membership-property-proof", "verify_list_membership_property_presentation"],
  ["r8-invisible-reputation-presentation.json", "r8-invisible-reputation-presentation", "verify_invisible_reputation_presentation"],
];

function print_progress(text) { console.log(text); }

function is_a_plain_json_object(value) { return value !== null && typeof value === "object" && !Array.isArray(value); }

function json_values_are_equal(first_value, second_value) {
  if (Array.isArray(first_value) || Array.isArray(second_value)) {
    return Array.isArray(first_value) && Array.isArray(second_value) && first_value.length === second_value.length
      && first_value.every((member, position) => json_values_are_equal(member, second_value[position]));
  }
  if (is_a_plain_json_object(first_value) || is_a_plain_json_object(second_value)) {
    if (!(is_a_plain_json_object(first_value) && is_a_plain_json_object(second_value))) { return false; }
    const first_names = Object.keys(first_value).sort();
    const second_names = Object.keys(second_value).sort();
    return json_values_are_equal(first_names, second_names) && first_names.every((name) => json_values_are_equal(first_value[name], second_value[name]));
  }
  return first_value === second_value;
}

function list_the_files_below(directory, suffix) {
  const found = [];
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) { found.push(...list_the_files_below(path, suffix)); } else if (entry.name.endsWith(suffix)) { found.push(path); }
  }
  return found.sort();
}

// Makes a write, a new directory, a started process and a network connection throw (and be recorded in `seen`) until the returned function is called.
function install_the_guards_against_side_effects(seen) {
  const originals = [];
  function patch(owner, name, replacement) {
    if (owner && typeof owner[name] === "function") { originals.push([owner, name, owner[name]]); owner[name] = replacement; }
  }
  function refusing(kind) { return function refused() { seen.push(kind); throw new Error("side effect while importing: " + kind); }; }
  const names_of_the_writing_functions = ["writeFile", "writeFileSync", "appendFile", "appendFileSync", "mkdir", "mkdirSync", "mkdtemp", "mkdtempSync", "rm", "rmSync", "rmdir", "rmdirSync",
    "unlink", "unlinkSync", "rename", "renameSync", "copyFile", "copyFileSync", "cp", "cpSync", "createWriteStream", "symlink", "symlinkSync", "truncate", "truncateSync", "chmod", "chmodSync"];
  for (const name of names_of_the_writing_functions) { patch(fs, name, refusing("fs." + name)); patch(fs.promises, name, refusing("fs.promises." + name)); }
  const real_open_sync = fs.openSync;
  patch(fs, "openSync", function guarded_open_sync(path, flags, ...rest) {
    if (flags !== undefined && flags !== "r" && flags !== 0 && flags !== "rs") { seen.push("fs.openSync with flags " + String(flags) + ": " + String(path)); throw new Error("side effect while importing: fs.openSync for writing"); }
    return real_open_sync.call(fs, path, flags, ...rest);
  });
  for (const name of ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"]) { patch(childProcess, name, refusing("child_process." + name)); }
  patch(net, "connect", refusing("net.connect"));
  patch(net, "createConnection", refusing("net.createConnection"));
  patch(net.Socket.prototype, "connect", refusing("net.Socket.connect"));
  for (const name of ["lookup", "resolve", "resolve4", "resolve6"]) { patch(dns, name, refusing("dns." + name)); }
  for (const name of ["request", "get"]) { patch(http, name, refusing("http." + name)); patch(https, name, refusing("https." + name)); }
  syncBuiltinESMExports();
  return function restore_everything() {
    for (const [owner, name, original] of originals.reverse()) { owner[name] = original; }
    syncBuiltinESMExports();
  };
}

async function import_every_module_of_the_package(package_directory, report) {
  const seen = [];
  const imported = [];
  const failures = [];
  const files = [...list_the_files_below(join(package_directory, "javascript", "src"), ".mjs")];
  for (const recipe_entry of fs.readdirSync(join(package_directory, "recipes"), { withFileTypes: true })) {
    if (recipe_entry.isDirectory() && fs.existsSync(join(package_directory, "recipes", recipe_entry.name, "javascript"))) {
      files.push(...list_the_files_below(join(package_directory, "recipes", recipe_entry.name, "javascript"), ".mjs"));
    }
  }
  const restore = install_the_guards_against_side_effects(seen);
  try {
    for (const file of files) {
      const label = relative(package_directory, file).split(sep).join("/");
      try { await import(pathToFileURL(file).href); imported.push(label); } catch (problem) { failures.push({ module: label, error: `${problem && problem.constructor ? problem.constructor.name : "Error"}: ${problem && problem.message}` }); }
    }
  } finally {
    restore();
  }
  report.modules_imported = imported;
  report.modules_that_failed_to_import = failures;
  report.side_effects_seen_while_importing = seen;
}

async function read_the_public_surface(library, report) {
  report.public_names = Object.keys(library).sort();
  report.public_names_that_are_not_callable = report.public_names.filter((name) => typeof library[name] !== "function");
  const names_of_the_options_that_were_read = [];
  const recording_options = new Proxy({}, { get(target, name) { if (typeof name === "string") { names_of_the_options_that_were_read.push(name); } return undefined; }, has() { return false; } });
  const refusal = await library.verify_scoped_nickname_presentation(recording_options);
  report.verify_scoped_nickname_presentation = { option_names_read: [...new Set(names_of_the_options_that_were_read)].sort(), keys_of_a_refusal: Object.keys(refusal).sort(), reason_of_the_refusal: refusal.reason_for_rejection };
}

async function run_the_presentation_vectors_of_one_bundled_file(library, vector_directory, file_name, recipe_directory, verify_function_name) {
  const document = JSON.parse(fs.readFileSync(join(vector_directory, file_name), "utf8"));
  const presentation_vectors = document.presentation_vectors;
  if (presentation_vectors.verify_function !== verify_function_name) { throw new Error(`${file_name}: names the verify function ${JSON.stringify(presentation_vectors.verify_function)}, expected ${JSON.stringify(verify_function_name)}`); }
  const verify_function = library[verify_function_name];
  const world = presentation_vectors.verifier_world;
  let cases_run = 0;
  let accepted = 0;
  let refused = 0;
  const mismatches = [];
  const reasons_seen = new Set();
  const names_of_the_cases = [];
  const result_member_lists_seen = new Set();
  for (const sequence of presentation_vectors.sequences) {
    const registries = { challenge_registry: new library.SingleUseChallengeRegistryHeldInProcessMemory() };
    for (const one_case of sequence.cases) {
      const options = { ...(world.options || {}), ...(one_case.options_override || {}) };
      const roots_override = one_case.roots_override || {};
      const list_records = roots_override.signed_root_records !== undefined ? roots_override.signed_root_records : (world.signed_root_records || []);
      const list_keys = roots_override.trusted_publisher_public_keys_hexadecimal !== undefined ? roots_override.trusted_publisher_public_keys_hexadecimal : (world.trusted_publisher_public_keys_hexadecimal || []);
      options.trusted_signed_list_roots = roots_override.records_passed_without_verification === true ? [...list_records] : library.trust_signed_list_roots([...list_records], [...list_keys]);
      const marks_override = one_case.marks_roots_override || {};
      const marks_records = marks_override.signed_marks_root_records !== undefined ? marks_override.signed_marks_root_records : world.signed_marks_root_records;
      if (marks_records !== undefined && marks_records !== null) {
        const marks_keys = marks_override.trusted_mark_publisher_public_keys_hexadecimal !== undefined ? marks_override.trusted_mark_publisher_public_keys_hexadecimal : (world.trusted_mark_publisher_public_keys_hexadecimal || []);
        options.trusted_signed_marks_roots = marks_override.records_passed_without_verification === true ? [...marks_records] : library.trust_signed_marks_roots([...marks_records], [...marks_keys]);
      }
      options.presentation = one_case.presentation;
      options.expected_challenge = one_case.expected_challenge;
      Object.assign(options, registries);
      let verdict;
      try {
        verdict = JSON.parse(JSON.stringify(await verify_function(options)));
      } catch (problem) {
        verdict = { raised_an_exception_of_class: problem && problem.constructor ? problem.constructor.name : "unknown" };
      }
      const differing_members = Object.keys(one_case.expected).filter((member_name) => !(member_name in verdict) || !json_values_are_equal(verdict[member_name], one_case.expected[member_name]));
      cases_run += 1;
      names_of_the_cases.push(sequence.name + " / " + one_case.name);
      result_member_lists_seen.add(JSON.stringify(Object.keys(verdict).sort()));
      if (verdict.is_valid === true) { accepted += 1; } else { refused += 1; reasons_seen.add(String(verdict.reason_for_rejection)); }
      if (differing_members.length > 0) { mismatches.push({ sequence: sequence.name, case: one_case.name, members_that_differ: differing_members, expected: one_case.expected, found: verdict }); }
    }
  }
  return { cases_run, accepted, refused, distinct_reasons_for_rejection: [...reasons_seen].sort(), mismatches, result_member_names_seen: [...result_member_lists_seen].sort().map((text) => JSON.parse(text)), names_of_the_cases };
}

async function main() {
  const started_at = performance.now();
  const project_directory = resolve(process.cwd());
  const entries_of_the_project_directory_at_the_start = fs.readdirSync(project_directory).sort();
  const report = { language: "javascript", node_version: process.version, project_directory_entries_at_the_start: entries_of_the_project_directory_at_the_start };
  const package_json_path = fileURLToPath(import.meta.resolve(`${NAME_OF_THE_PACKAGE}/package.json`));
  const package_directory = dirname(package_json_path);
  report.package_directory = package_directory;
  report.package_was_imported_from_the_node_modules_of_this_project = package_directory.startsWith(join(project_directory, "node_modules") + sep);
  const manifest = JSON.parse(fs.readFileSync(package_json_path, "utf8"));
  report.package_version = manifest.version;
  report.directories_found_inside_the_package = Object.fromEntries(["javascript", "recipes", "spec", "vectors", "parameters"].map((name) => [name, fs.existsSync(join(package_directory, name))]));
  print_progress("imports every module of the package (guards against side effects are on) ...");
  await import_every_module_of_the_package(package_directory, report);
  const library = await import(NAME_OF_THE_PACKAGE);
  await read_the_public_surface(library, report);
  report.vector_files = {};
  // `--only-the-imports` (used by the negative controls of gate C8.3, which need the verdict of the import guards on a damaged package in seconds): steps 1 to 3 only
  const the_vectors_are_not_run = process.argv.slice(2).includes("--only-the-imports");
  report.the_vectors_were_not_run_because_only_the_imports_were_asked_for = the_vectors_are_not_run;
  for (const [file_name, recipe_directory, verify_function_name] of (the_vectors_are_not_run ? [] : VECTOR_FILES_THAT_ARE_RUN)) {
    print_progress(`runs the presentation vectors of ${file_name} through ${verify_function_name} ...`);
    const result = await run_the_presentation_vectors_of_one_bundled_file(library, join(package_directory, "vectors"), file_name, recipe_directory, verify_function_name);
    report.vector_files[file_name] = result;
    print_progress(`  ${result.cases_run} cases: ${result.accepted} accepted, ${result.refused} refused, ${result.mismatches.length} mismatches`);
  }
  report.project_directory_entries_at_the_end = fs.readdirSync(project_directory).sort();
  report.seconds = Math.round((performance.now() - started_at) / 100) / 10;
  // the report is written to a pipe, and the process ends itself right after main() (see below): wait until the whole text has been handed to the operating system, or the last line arrives cut short (found by the first full run of this program)
  await new Promise((resolve) => { process.stdout.write(JSON.stringify(report) + "\n", resolve); });
}

main().then(() => {
  // snarkjs keeps worker threads alive after a proof check (the library's own runner shuts them down; this program reaches them through the package entry, so it ends the process itself)
  process.exit(0);
}, (problem) => {
  console.error("CANNOT RUN: " + (problem && problem.stack ? problem.stack : String(problem)));
  process.exit(2);
});
