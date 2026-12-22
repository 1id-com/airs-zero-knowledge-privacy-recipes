"""The planted defects of gate C8.3 (the two packages) in the PACKAGING FILES (setup.py, MANIFEST.in, pyproject.toml, package.json, the version line of the library) and in the two programs that run inside the
installed packages (tools/installed_package_checks/); used by tools/mutation_checks_of_the_phase_8_gates.py (entry c8_3_packaging_files_and_installed_programs).

WHAT THE ENTRY ASKS. The gate builds the wheel, the source distribution and the npm tarball from a clean export and installs each alone; it must refuse a package that is built wrongly. Each defect here is a
change of ONE packaging file that makes a real package wrong in a way a real mistake could (a tree left out of the wheel, a file added that is not meant to ship, a pin loosened, a licence or a version that
differs between the two packages, an install script, a library that is not in the tarball). A private copy of a run for this gate holds REAL copies of those four root files and of the library's version
line (the machinery links every other root entry: see make_a_private_copy_and_for_gate_c8_9_link_in_every_other_gate_file_and_every_evidence_entry in tools/mutation_checks_of_the_phase_8_gates.py).

THE CHECK IN WHICH EACH MUST FAIL is typed from reading the gate and then MEASURED by the first run (the note at the foot of this docstring says where the measurement differs from the typed number and why).
The gate runs the build inside check 1, so a defect that makes the build fail or makes an installed program report a problem is seen in check 1 ("the packages tool exited with status 1"): that is
the TOOL's own refusal, and it is the first one a reader meets. A defect that leaves a working package with a wrong content is seen by check 2, a wrong metadata by check 1, a wrong list of names by check 5.

EQUIVALENT DEFECTS, considered and NOT planted (a defect that no input of the gate's world can show is not a defect of the gate):
  - MANIFEST.in `global-exclude __pycache__`, `*.py[cod]`, `*.zkey`, `*.wasm`, `*.ptau`: a clean export holds none of those files (the release manifest leaves out the proving files and the export has no bytecode),
    so removing a line changes nothing. The gate's own refusal of such a member is shown by its negative controls (a planted member in a copy of the archive).
  - MANIFEST.in `include README.md`, `include pyproject.toml`, `include setup.py`: setuptools puts the readme named in pyproject.toml, pyproject.toml and setup.py into every source distribution whatever
    MANIFEST.in says.
  - setup.py: the refusals `if not source_tree.is_dir()` and `if not files_to_copy` cannot be reached with a clean export (every tree exists and every pattern matches); widening a pattern of the `parameters`
    tree (`*/verification_key.json` to `*/*.json`) adds nothing, because the export holds exactly the three released files in each parameter directory.
  - MANIFEST.in `graft python` (measured 2026-12-18 by the first calibration run: the mutant survived all eight checks, so the source distribution is the same without the line). setuptools puts into every
    source distribution "pure Python module files implied by the py-modules and packages configuration parameters" and "all files specified by the package-data and data-files configuration parameters"
    (https://setuptools.pypa.io/en/latest/userguide/miscellaneous.html, "Controlling files in the distribution"), and the library is exactly that: the packages that pyproject.toml finds under python/ and the
    one data file that its package-data line names. The line is a second route to files that a first route already brings.
  - pyproject.toml `package-data` line ALONE (measured the same way: survived). The Node worker of the Python prover is also in the source distribution through the first route above and in the wheel
    through the default `include-package-data = true`, which takes the files of the source distribution that lie inside a package. The DOUBLE fault (the package-data line gone AND include-package-data
    false) leaves the worker out of the wheel, and that one is planted below.

MEASURED DIFFERENCES FROM THE TYPED NUMBER (the first calibration run, 2026-12-18):
  - setup_copies_a_tree_that_is_not_meant_to_ship fails in check 1, not 2: the tree `tools` that the planted line copies is not in the source distribution (MANIFEST.in does not graft it), and the wheel is
    built FROM the source distribution, so setup.py's own refusal of a missing tree stops the build ("the packages tool exited with status 1"). The defect that check 2 sees (a tree that the source
    distribution does hold, copied into the wheel where it does not belong) is planted by setup_copies_the_javascript_modules_of_the_recipes_into_the_wheel.
"""
from __future__ import annotations

from typing import List

from mutation_definitions_support_for_the_phase_7_gates import Mutation, plant_a_defect_that_the_gate_must_catch_in_the_named_checks as plant

NUMBER_OF_CHECKS_RUN_AGAINST_EVERY_COPY = 8

SETUP = "setup.py"
MANIFEST = "MANIFEST.in"
PYPROJECT = "pyproject.toml"
PACKAGE_JSON = "package.json"
LIBRARY_INIT = "python/airs_zero_knowledge_privacy_recipes/__init__.py"
PYTHON_PROGRAM = "tools/installed_package_checks/run_the_bundled_vectors_against_the_installed_python_package.py"
NPM_PROGRAM = "tools/installed_package_checks/run_the_bundled_vectors_against_the_installed_npm_package.mjs"

MUTATIONS: List[Mutation] = [

  # ----- setup.py: what the wheel copies into the package
  plant("setup_does_not_copy_the_vectors_into_the_wheel", "the wheel has no _vectors tree: an installed program cannot run the bundled test vectors",
        SETUP, '  ("vectors", "_vectors", ("*.json", "README.md")),\n', "", 1),
  plant("setup_leaves_the_provenance_pages_out_of_the_wheel", "the wheel holds the verification keys but not the pages that say where they come from",
        SETUP, '("*/verification_key.json", "*/parameter_files_record.json", "*/PROVENANCE.md")', '("*/verification_key.json", "*/parameter_files_record.json")', 2),
  plant("setup_leaves_the_recipe_readmes_out_of_the_wheel", "the wheel holds the recipes without their READMEs",
        SETUP, '("*/python/*.py", "*/README.md", "*/LINKED_LIBRARIES.json")', '("*/python/*.py", "*/LINKED_LIBRARIES.json")', 2),
  plant("setup_leaves_the_linked_libraries_records_out_of_the_wheel", "the wheel holds the recipes without the records of the libraries that R9 and R10 link",
        SETUP, '("*/python/*.py", "*/README.md", "*/LINKED_LIBRARIES.json")', '("*/python/*.py", "*/README.md")', 2),
  plant("setup_copies_a_tree_that_is_not_meant_to_ship", "the wheel is meant to carry the tools of the repository as a data directory, but the source distribution that the wheel is built from has no such tree: the build fails",
        SETUP, '  ("vectors", "_vectors", ("*.json", "README.md")),\n', '  ("vectors", "_vectors", ("*.json", "README.md")),\n  ("tools", "_tools", ("*.py",)),\n', 1),
  plant("setup_copies_the_javascript_modules_of_the_recipes_into_the_wheel", "the wheel (a Python package) carries the JavaScript modules of the recipes, which the source distribution holds",
        SETUP, '("*/python/*.py", "*/README.md", "*/LINKED_LIBRARIES.json")', '("*/python/*.py", "*/README.md", "*/LINKED_LIBRARIES.json", "*/javascript/*.mjs")', 2),
  plant("setup_copies_nothing_at_all", "the build step loops over no tree: the wheel holds the library and none of its data",
        SETUP, "    for source_directory_name, directory_name_inside_package, patterns in TREES_COPIED_INTO_THE_PACKAGE_WITH_THE_PATTERNS_OF_THE_FILES_KEPT:\n",
        "    for source_directory_name, directory_name_inside_package, patterns in ():\n", 1),
  plant("setup_cuts_the_last_byte_of_every_provenance_page", "a copy that is not byte for byte the file of the export (a page that lost its last byte)",
        SETUP, "        shutil.copyfile(source_tree / relative_path, destination_path)\n",
        '        shutil.copyfile(source_tree / relative_path, destination_path)\n        if relative_path.name == "PROVENANCE.md":\n          destination_path.write_bytes(destination_path.read_bytes()[:-1])\n', 2),

  # ----- MANIFEST.in: what the source distribution holds (the wheel is built FROM it)
  plant("manifest_does_not_graft_the_vectors", "the source distribution has no vectors, so the wheel made from it cannot copy them", MANIFEST, "graft vectors\n", "", 1),
  plant("manifest_does_not_graft_the_recipes", "the source distribution has no recipes", MANIFEST, "graft recipes\n", "", 1),
  plant("manifest_does_not_graft_the_specification", "the source distribution has no specification files", MANIFEST, "graft spec\n", "", 1),
  plant("manifest_leaves_the_parameters_directory_out", "the source distribution has no parameters directory", MANIFEST, "recursive-include parameters *.json *.md\n", "", 1),
  plant("manifest_leaves_the_provenance_pages_of_the_parameters_out", "the source distribution (and the wheel made from it) has no provenance page",
        MANIFEST, "recursive-include parameters *.json *.md\n", "recursive-include parameters *.json\n", 2),
  plant("manifest_grafts_the_tools_directory_too", "the source distribution carries the tools of the repository", MANIFEST, "graft vectors\n", "graft vectors\ngraft tools\n", 2),
  plant("manifest_grafts_the_javascript_directory_too", "the source distribution carries the JavaScript library", MANIFEST, "graft vectors\n", "graft vectors\ngraft javascript\n", 2),
  plant("manifest_does_not_include_the_requirements_file", "the source distribution lacks the file that pins the requirements", MANIFEST, "include requirements-dev.txt\n", "", 2),

  # ----- pyproject.toml: the metadata of the wheel and of the source distribution
  plant("pyproject_allows_python_3_8", "a wider python range than the library supports", PYPROJECT, 'requires-python = ">=3.9"', 'requires-python = ">=3.8"', 1),
  plant("pyproject_names_another_licence", "a licence that is not the one that the draft states", PYPROJECT, 'license = "GPL-3.0-only"', 'license = "MIT"', 1),
  plant("pyproject_names_another_package_name", "the distribution has another name than the npm package", PYPROJECT, 'name = "airs-zero-knowledge-privacy-recipes"\n', 'name = "airs-zkpr"\n', 1),
  plant("pyproject_loosens_the_pin_of_py_ecc", "a requirement that is not the exact pin of requirements-dev.txt", PYPROJECT, '  "py_ecc==8.0.0",\n', '  "py_ecc>=8.0.0",\n', 1),
  plant("pyproject_loosens_the_pin_of_cryptography", "a requirement that is not the exact pin of requirements-dev.txt", PYPROJECT, '  "cryptography==51.0.1",\n', '  "cryptography>=51.0.1",\n', 1),
  plant("pyproject_drops_the_cryptography_requirement", "a library that imports cryptography but does not require it", PYPROJECT, '  "cryptography==51.0.1",\n', "", 1),
  plant("pyproject_drops_the_anoncreds_extra", "the extra that names the AnonCreds library is gone", PYPROJECT, 'anoncreds = ["anoncreds==0.2.3"]\n', "", 1),
  plant("pyproject_loosens_the_pin_of_the_oneid_extra", "an extra that is not the exact pin of requirements-dev.txt", PYPROJECT, 'oneid = ["oneid==4.0.0"]', 'oneid = ["oneid>=4.0.0"]', 1),
  plant("pyproject_description_does_not_say_experimental", "a description that no longer warns that R5 and Level B are experimental",
        PYPROJECT, "(hardware-key proofs) are experimental.\"", "(hardware-key proofs) are fine.\"", 1),
  plant("pyproject_drops_the_experimental_keyword", "keywords that no longer say experimental", PYPROJECT, '"circom", "experimental"]', '"circom"]', 1),
  plant("pyproject_claims_production_stability", "a classifier that says Production/Stable for an alpha package",
        PYPROJECT, '"Development Status :: 3 - Alpha"', '"Development Status :: 5 - Production/Stable"', 1),
  plant("pyproject_names_another_homepage", "a project URL that is not the repository", PYPROJECT, 'Homepage = "https://github.com/1id-com/airs-zero-knowledge-privacy-recipes"', 'Homepage = "https://example.org/airs"', 1),
  plant("pyproject_names_no_readme", "no long description", PYPROJECT, 'readme = "README.md"\n', "", 1),
  plant("pyproject_does_not_package_the_node_worker_and_does_not_include_package_data", "the Node worker that the Python prover runs is not in the wheel (a double fault: see the equivalent defects above)",
        PYPROJECT, 'airs_zero_knowledge_privacy_recipes = ["proving/node_worker/*.mjs"]', "airs_zero_knowledge_privacy_recipes = []", 2,
        additional_replacements_in_the_same_file=(('package-dir = { "" = "python" }\n', 'package-dir = { "" = "python" }\ninclude-package-data = false\n'),)),
  plant("library_says_another_version_than_the_npm_package", "the version line of the library (the wheel takes its version from it) differs from the npm manifest",
        LIBRARY_INIT, '__version__ = "0.1.0"\n', '__version__ = "0.1.1"\n', 1),

  # ----- package.json: the metadata and the file list of the npm tarball
  plant("npm_manifest_says_another_version", "the npm version differs from the wheel's", PACKAGE_JSON, '"version": "0.1.0",', '"version": "0.1.1",', 1),
  plant("npm_manifest_names_another_licence", "the npm licence is not the wheel's", PACKAGE_JSON, '"license": "GPL-3.0-only",', '"license": "MIT",', 1),
  plant("npm_manifest_allows_node_18", "a wider Node range than the library supports", PACKAGE_JSON, '"engines": { "node": ">=20" },', '"engines": { "node": ">=18" },', 1),
  plant("npm_manifest_depends_on_another_snarkjs", "a dependency that is not the version of the lock file", PACKAGE_JSON, '"snarkjs": "0.8.0"', '"snarkjs": "0.7.0"', 1),
  plant("npm_manifest_is_commonjs", "a package type that is not module", PACKAGE_JSON, '"type": "module",', '"type": "commonjs",', 1),
  plant("npm_manifest_has_a_postinstall_script", "code that would run when the package is installed", PACKAGE_JSON,
        '"main": "./javascript/src/index.mjs",', '"scripts": { "postinstall": "node -e 0" },\n  "main": "./javascript/src/index.mjs",', 1),
  plant("npm_manifest_is_private", "a package that could not be published", PACKAGE_JSON, '"type": "module",', '"private": true,\n  "type": "module",', 1),
  plant("npm_manifest_main_names_a_missing_file", "a main entry that is not a file of the tarball", PACKAGE_JSON, '"main": "./javascript/src/index.mjs",', '"main": "./javascript/src/index_missing.mjs",', 1),
  plant("npm_manifest_installs_a_program", "a bin entry for a package that promises no program",
        PACKAGE_JSON, '"main": "./javascript/src/index.mjs",', '"main": "./javascript/src/index.mjs",\n  "bin": { "airs-zkpr": "./javascript/src/index.mjs" },', 1),
  plant("npm_manifest_exports_lose_the_package_json_entry", "an exports map without ./package.json: tools cannot find the package's own manifest",
        PACKAGE_JSON, '    "./recipes/*": "./recipes/*",\n    "./package.json": "./package.json"\n', '    "./recipes/*": "./recipes/*"\n', 1),
  plant("npm_manifest_files_lose_the_library_source", "a tarball without the library", PACKAGE_JSON, '    "javascript/src",\n', "", 1),
  plant("npm_manifest_files_lose_the_vectors", "a tarball without the vectors", PACKAGE_JSON, '    "vectors",\n', "", 1),
  plant("npm_manifest_files_lose_the_specification", "a tarball without the specification files", PACKAGE_JSON, '    "spec/*.json",\n', "", 1),
  plant("npm_manifest_files_lose_the_provenance_pages", "a tarball whose verification keys have no provenance page",
        PACKAGE_JSON, '    "parameters/*/parameter_files_record.json",\n    "parameters/*/PROVENANCE.md"\n', '    "parameters/*/parameter_files_record.json"\n', 2),
  plant("npm_manifest_files_lose_the_recipe_readmes", "a tarball whose recipes have no README", PACKAGE_JSON, '    "recipes/*/README.md",\n', "", 2),
  plant("npm_manifest_files_add_the_tools_directory", "a tarball that carries the tools of the repository", PACKAGE_JSON, '    "vectors",\n', '    "vectors",\n    "tools",\n', 2),
  plant("npm_manifest_names_another_homepage", "a homepage that is not the repository", PACKAGE_JSON,
        '"homepage": "https://github.com/1id-com/airs-zero-knowledge-privacy-recipes",', '"homepage": "https://example.org/airs",', 1),
  plant("npm_manifest_description_does_not_say_experimental", "a description that no longer warns that R5 and Level B are experimental",
        PACKAGE_JSON, "(hardware-key proofs) are experimental.\",", "(hardware-key proofs) are fine.\",", 1),
  plant("npm_manifest_drops_the_experimental_keyword", "keywords that no longer say experimental", PACKAGE_JSON, '"circom", "experimental"],', '"circom"],', 1),

  # ----- the program that runs inside the installed wheel (reporting what a correct package shows; defects that only matter for a wrong library are the gate's own controls)
  plant("python_program_guard_does_not_see_a_write_in_mode_w", "the guard that records a file written at import no longer sees mode w",
        PYTHON_PROGRAM, 'if any(character in str(mode) for character in "wax+"):', 'if any(character in str(mode) for character in "ax+"):', 8),

  # ----- the program that runs inside the installed tarball
  plant("npm_program_says_another_package_version", "the program reports a version that is not the installed package's", NPM_PROGRAM,
        "  report.package_version = manifest.version;\n", '  report.package_version = "0.0.0";\n', 4),
  plant("npm_program_does_not_count_a_case", "the program counts one case less than it runs", NPM_PROGRAM, "      cases_run += 1;\n", "", 4),
  plant("npm_program_lists_one_public_name_less", "the program reports a public surface without its first name", NPM_PROGRAM,
        "  report.public_names = Object.keys(library).sort();\n", "  report.public_names = Object.keys(library).sort().slice(1);\n", 5),
  plant("npm_program_imports_no_module_of_the_library", "the program imports the modules of the recipes only; the guard has nothing to guard for the library", NPM_PROGRAM,
        'const files = [...list_the_files_below(join(package_directory, "javascript", "src"), ".mjs")];', "const files = [];", 4),
  plant("npm_guard_does_not_see_fs_write_file_sync", "the guard that records a file written at import no longer knows fs.writeFileSync",
        NPM_PROGRAM, 'const names_of_the_writing_functions = ["writeFile", "writeFileSync", "appendFile",', 'const names_of_the_writing_functions = ["writeFile", "appendFile",', 8),
]
