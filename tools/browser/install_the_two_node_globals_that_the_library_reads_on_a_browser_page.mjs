// Development tool (not part of the released library). The library reads two globals that only Node has: `Buffer` (everywhere: Buffer.from, Buffer.concat, ...) and `process.env` (at load time, to look for
// the two environment variables that override the folders of the specification and of the parameter files). They are not imports, so no import map can supply them: a page must define them BEFORE the
// library is loaded. This is the whole of what the page defines (gate C8.4 check 5 lists it in its evidence, and shows that the library does not load without it). A bundler (webpack, vite) does the
// same for an application; the library itself is not changed. DECISIONS F66 records it as a finding for the human: with a change of two lines in two files the library would load without `process`.
import { BufferSubsetAsAUint8ArraySubclass } from "./shims_of_the_node_modules_that_the_library_imports/node_buffer_subset_as_a_uint8array_subclass_for_a_browser_page.mjs";

export const NAMES_OF_THE_GLOBALS_THAT_THIS_MODULE_DEFINES = Object.freeze(["Buffer", "process"]);

export function install_the_two_node_globals_that_the_library_reads() {
  globalThis.Buffer = BufferSubsetAsAUint8ArraySubclass;
  globalThis.process = { env: {} };
}
