// Development tool (not part of the released library). The "implementation" that the cases of the shims (tests_of_the_shims_that_run_the_same_in_node_and_in_the_browser.mjs) are run against when
// they are run against the SHIMS: the same module serves the Node run of the shims and the browser page. The shims are imported by their paths relative to this file, which are the URLs
// that the import map of the page gives them, so the page and the library use the very same module instances.
import { BufferSubsetAsAUint8ArraySubclass } from "./shims_of_the_node_modules_that_the_library_imports/node_buffer_subset_as_a_uint8array_subclass_for_a_browser_page.mjs";
import * as path_shim from "./shims_of_the_node_modules_that_the_library_imports/node_path_replacement_with_posix_functions_only.mjs";
import * as url_shim from "./shims_of_the_node_modules_that_the_library_imports/node_url_replacement_that_reads_paths_from_file_and_http_urls.mjs";
import * as fs_shim from "./shims_of_the_node_modules_that_the_library_imports/node_fs_replacement_that_reads_files_from_memory_only.mjs";
import * as crypto_shim from "./shims_of_the_node_modules_that_the_library_imports/node_crypto_replacement_with_sha2_random_and_ed25519_verification_only.mjs";
import * as os_and_child_process_shim from "./shims_of_the_node_modules_that_the_library_imports/node_os_and_child_process_replacements_that_refuse_every_call.mjs";

export const IMPLEMENTATION_THAT_USES_THE_SHIMS = {
  name: "the shims",
  is_a_browser_shim: true,
  Buffer: BufferSubsetAsAUint8ArraySubclass,
  path: path_shim,
  url: url_shim,
  fs: fs_shim,
  crypto: crypto_shim,
  os_and_child_process: os_and_child_process_shim,
  async prepare_the_files_of_the_fs_cases(files_by_virtual_path) {
    fs_shim.remove_every_file_from_the_memory_file_system();
    for (const [virtual_path, octets] of Object.entries(files_by_virtual_path)) { fs_shim.put_a_file_into_the_memory_file_system(virtual_path, octets); }
    // the URL of a virtual path with each part of the path percent-encoded, made here and not by the shim that is tested
    const make_a_url_of_a_virtual_path = (virtual_path) => new URL("file://" + virtual_path.split("/").map(encodeURIComponent).join("/"));
    return { fs: fs_shim, make_a_url_of_a_virtual_path, async clean_up() { fs_shim.remove_every_file_from_the_memory_file_system(); } };
  }
};
