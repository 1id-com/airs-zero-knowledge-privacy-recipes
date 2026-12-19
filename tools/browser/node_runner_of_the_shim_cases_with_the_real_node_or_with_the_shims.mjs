// Development tool (not part of the released library). Runs the cases of the shims (tests_of_the_shims_that_run_the_same_in_node_and_in_the_browser.mjs) in Node, against
//   --implementation real    the REAL Buffer, path, url, fs and crypto of Node (the reference),
//   --implementation shims   the browser shims, executed by Node.
// Usage: node tools/browser/node_runner_of_the_shim_cases_with_the_real_node_or_with_the_shims.mjs --implementation real|shims --cases FILE --output FILE
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, existsSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, posix } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as node_crypto from "node:crypto";
import { run_every_shim_case } from "./tests_of_the_shims_that_run_the_same_in_node_and_in_the_browser.mjs";

function read_the_command_line() {
  const values = {};
  const arguments_of_the_command = process.argv.slice(2);
  for (let position = 0; position < arguments_of_the_command.length; position += 2) {
    if (!["--implementation", "--cases", "--output"].includes(arguments_of_the_command[position]) || arguments_of_the_command[position + 1] === undefined) {
      process.stderr.write("usage: node node_runner_of_the_shim_cases_with_the_real_node_or_with_the_shims.mjs --implementation real|shims --cases FILE --output FILE\n");
      process.exit(2);
    }
    values[arguments_of_the_command[position]] = arguments_of_the_command[position + 1];
  }
  return values;
}

function make_the_implementation_that_uses_the_real_node() {
  return {
    name: "the real modules of Node",
    is_a_browser_shim: false,
    Buffer,
    path: posix,
    url: { fileURLToPath },
    crypto: node_crypto,
    async prepare_the_files_of_the_fs_cases(files_by_virtual_path) {
      // the virtual path "/a/b" is the file "<root>/a/b" of a new temporary folder; what the cases say about a path is the same on both sides
      const root_folder = mkdtempSync(join(tmpdir(), "airs_zkpr_shim_cases_"));
      for (const [virtual_path, octets] of Object.entries(files_by_virtual_path)) {
        mkdirSync(dirname(join(root_folder, virtual_path)), { recursive: true });
        writeFileSync(join(root_folder, virtual_path), octets);
      }
      // only absolute virtual paths are inside the temporary folder; a URL object is already the real thing (make_a_url_of_a_virtual_path below made it from a real path)
      const real_path_of = (virtual_path) => (virtual_path instanceof URL ? virtual_path : (virtual_path.startsWith("/") ? join(root_folder, virtual_path) : virtual_path));
      return {
        fs: {
          existsSync: (virtual_path) => existsSync(real_path_of(virtual_path)),
          readFileSync: (virtual_path, options) => readFileSync(real_path_of(virtual_path), options),
          statSync: (virtual_path) => statSync(real_path_of(virtual_path)),
          readdirSync: (virtual_path) => readdirSync(real_path_of(virtual_path))
        },
        make_a_url_of_a_virtual_path: (virtual_path) => pathToFileURL(real_path_of(virtual_path)), // a file: URL with the percent-encoding that Node makes (a space is %20, a percent sign is %25)
        async clean_up() { rmSync(root_folder, { recursive: true, force: true }); }
      };
    }
  };
}

const command_line = read_the_command_line();
const cases_document = JSON.parse(readFileSync(command_line["--cases"], "utf8"));
let implementation;
if (command_line["--implementation"] === "real") {
  implementation = make_the_implementation_that_uses_the_real_node();
} else if (command_line["--implementation"] === "shims") {
  implementation = { ...(await import("./implementation_of_the_shim_tests_that_uses_the_shims.mjs")).IMPLEMENTATION_THAT_USES_THE_SHIMS, name: "the shims, in Node" };
} else {
  process.stderr.write("--implementation must be real or shims\n");
  process.exit(2);
}
const answers = await run_every_shim_case(cases_document, implementation);
writeFileSync(command_line["--output"], JSON.stringify(answers) + "\n");
process.stdout.write(`${implementation.name}: ${answers.buffer.length} buffer, ${answers.sha2.length} sha2, ${answers.ed25519.length} ed25519, ${answers.path.length} path, ${answers.url.length} url, ${answers.fs.length} fs cases\n`);
