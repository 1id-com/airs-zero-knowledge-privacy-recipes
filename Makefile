# Makefile -- airs-zero-knowledge-privacy-recipes
#
# SAFETY: this Makefile holds no credential of any kind and never runs `git push` or `git commit`.
#
# Typical use:  make build  &&  make test        (make test-full also runs the very slow gates)

SHELL := /bin/bash
.DEFAULT_GOAL := help

PYTHON_FOR_VENV_312 ?= python3.12
PYTHON_FOR_VENV_39 ?= python3
VENV_312 := .venv312
VENV_39 := .venv39
PY312 := $(VENV_312)/bin/python
PY39 := $(VENV_39)/bin/python
MARKER_NAME := .airs_requirements_installed_marker
NODE_MARKER := node_modules/.airs_npm_ci_marker

.PHONY: help build build-python-environments build-node-modules spec-check build-circuits \
        parameters parameters-check proving-key-assets-for-upload \
        test test-full test-python-3-9 browser-test packages demo demo-r5 provenance licence-report clean distclean

help:
	@echo "Targets:"
	@echo "  build             virtualenvs (python 3.12 and 3.9), npm ci, spec check, circuit compile"
	@echo "  parameters        fetch the proving files that this repository does not carry (keys of R8 and Level B, the P-256 witness calculator) from the assets of its release, checking every byte against its record"
	@echo "                    (PARAMETER_DIRECTORIES_TO_FETCH=\"name name\" restricts it to some directories under parameters/; FETCH_TOOL_EXTRA_OPTIONS=\"--base-url URL ...\" gives the fetch tool more options, which gate C8.5A uses to fetch from a server of its own)"
	@echo "  parameters-check  say which of those files are present, absent or wrong (no network)"
	@echo "  proving-key-assets-for-upload"
	@echo "                    for the maintainer: copy the present, correct proving files to build/proving_key_assets_for_upload under the names the release assets must have"
	@echo "  test              run every gate except the slow ones (one PASS/FAIL line each, final tally)"
	@echo "  test-full         run every gate including the slow ones (needs large powers-of-tau downloads)"
	@echo "  test-python-3-9   run every non-slow gate under python 3.9"
	@echo "  browser-test      gate C8.4: run the JavaScript library in a headless Chromium (the vectors, a proof made in the page, the shims) and compare with Node; needs a Chromium on the path (or AIRS_ZKPR_CHROMIUM); builds the Python 3.12 environment and node_modules first when they are missing (about 1 minute once built)"
	@echo "  packages          gate C8.3: make the Python wheel, the source distribution and the npm tarball from a clean copy of the files, install each ALONE into an empty environment, run the bundled vectors against it, check the archives (about 100 s; needs the network the first time; nothing is uploaded; the archives stay in build/packages/dist/)"
	@echo "  demo              run the R8 worked example of Appendix A for real (needs 'make build' first): a robot is marked at shop A and refused at shop B (about 30 s, 3 real proofs)"
	@echo "  demo-r5           run the R5 'Break-Glass Seal' example for real (needs 'make build' first): a shop cannot read the box, the Disclosure Agent opens it only on its published conditions (about 35 s, 3 real proofs)"
	@echo "  provenance        write DEPENDENCIES.lock.json (every npm and pip package with version, integrity, licence)"
	@echo "  licence-report    gate C8.7: write docs/DEPENDENCY_LICENCE_REPORT.json and .md (the licences of everything the packages and their build depend on, what this repository does with each copyleft or unknown one; it chooses no licence)"
	@echo "  clean             remove build/ except the downloaded powers of tau"
	@echo "  distclean         remove build/, node_modules/ and both virtualenvs"

$(VENV_312)/$(MARKER_NAME): requirements-dev.txt
	$(PYTHON_FOR_VENV_312) -m venv $(VENV_312)
	$(PY312) -m pip install --quiet --upgrade pip
	$(PY312) -m pip install --quiet -r requirements-dev.txt
	touch $@

$(VENV_39)/$(MARKER_NAME): requirements-dev.txt
	$(PYTHON_FOR_VENV_39) -m venv $(VENV_39)
	$(PY39) -m pip install --quiet --upgrade pip
	$(PY39) -m pip install --quiet -r requirements-dev.txt
	touch $@

build-python-environments: $(VENV_312)/$(MARKER_NAME) $(VENV_39)/$(MARKER_NAME)

# --ignore-scripts: no dependency may run an install script on this machine.
$(NODE_MARKER): package.json package-lock.json
	npm ci --ignore-scripts
	touch $@

build-node-modules: $(NODE_MARKER)

spec-check: $(VENV_312)/$(MARKER_NAME)
	$(PY312) tools/generate_circom_constants_from_spec.py --check

build-circuits: $(VENV_312)/$(MARKER_NAME) $(NODE_MARKER) spec-check
	$(PY312) tools/build_all_circuits.py

build: build-python-environments build-node-modules spec-check build-circuits
	@echo "BUILD OK"

# The proving keys of R1, R2, R4 and R5 (4 to 7 MB each) are in this repository. The larger proving files are NOT (they are left out of the repository, and the packages carry
# none of them): the keys of R8 and of Level B, and the 18 MB witness calculator of the P-256 circuit. They are assets of the release of this repository.
# `make parameters` fetches the files that are absent and checks every byte of every file against parameters/*/parameter_files_record.json. It never REBUILDS a key: a key that a setup
# makes again is a different key, which none of the verification keys of this repository can check, so a rebuilt key is not an alternative. It needs the release to be
# published; `make parameters-check` says which files are absent without using the network.
# PARAMETER_DIRECTORIES_TO_FETCH restricts the fetch to some of the directories under parameters/ (names separated by spaces; empty means all of them, 1.5 GB in all with the 1.26 GB key
# of the P-256 circuit). Example: make PARAMETER_DIRECTORIES_TO_FETCH="r8-invisible-reputation-16-marks r1-level-b-rsa-2048-hardware-key" parameters
PARAMETER_DIRECTORIES_TO_FETCH ?=
OPTIONS_THAT_RESTRICT_THE_FETCH_TO_THE_NAMED_PARAMETER_DIRECTORIES := $(foreach parameter_directory_name,$(PARAMETER_DIRECTORIES_TO_FETCH),--only $(parameter_directory_name))
# FETCH_TOOL_EXTRA_OPTIONS is given to the fetch tool as it stands (empty by default: the tool then fetches from the release of this repository, over https). Gate C8.5A uses it to point
# `make parameters` at a server of its own: FETCH_TOOL_EXTRA_OPTIONS="--base-url http://127.0.0.1:PORT/ --allow-an-insecure-test-server" (the tool accepts http only for 127.0.0.1 and localhost, and only with that option).
FETCH_TOOL_EXTRA_OPTIONS ?=

parameters: $(VENV_312)/$(MARKER_NAME)
	$(PY312) tools/fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py $(OPTIONS_THAT_RESTRICT_THE_FETCH_TO_THE_NAMED_PARAMETER_DIRECTORIES) $(FETCH_TOOL_EXTRA_OPTIONS)

parameters-check: $(VENV_312)/$(MARKER_NAME)
	$(PY312) tools/fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py --check $(OPTIONS_THAT_RESTRICT_THE_FETCH_TO_THE_NAMED_PARAMETER_DIRECTORIES)

# For the maintainer who publishes the release: the files to upload to it (every proving file must be present and equal to its record).
proving-key-assets-for-upload: $(VENV_312)/$(MARKER_NAME)
	$(PY312) tools/fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py --prepare-assets-directory build/proving_key_assets_for_upload

test: build-python-environments build-node-modules
	$(PY312) tools/run_all_gates.py

test-full: build-python-environments build-node-modules
	$(PY312) tools/run_all_gates.py --include-slow

test-python-3-9: build-python-environments build-node-modules
	$(PY39) tools/run_all_gates.py

# Gate C8.4 runs the JavaScript library in a headless Chromium, from small shims of the five modules of Node that the library imports and two globals that the page defines (the library
# files themselves are served unchanged): the 720 presentation cases of the vector files give the verdicts that the files and Node give, a presentation made inside the page is accepted by the Python
# and the Node verifiers, and the browser can reach 127.0.0.1 only. It needs a Chromium (chromium-browser, chromium, google-chrome-stable or google-chrome on the path, or AIRS_ZKPR_CHROMIUM naming one;
# AIRS_ZKPR_CHROMIUM_EXTRA_FLAGS adds flags, which the CI job of the browser uses for --no-sandbox). It starts nothing that outlives it and writes evidence/phase_c8_4_browser_test.json.
browser-test: $(VENV_312)/$(MARKER_NAME) $(NODE_MARKER)
	$(PY312) gates/gate_c8_4_*.py

# Gate C8.3 makes the three archives (Python wheel, source distribution, npm tarball) from a CLEAN COPY of the files of this repository, installs the wheel and the tarball each
# ALONE into an empty environment, runs the bundled vectors of R1, R2 and R8 against the installed copies, and checks metadata, contents, reproducibility and that no secret is inside.
# It uploads and publishes nothing. The archives it made are kept in build/packages/dist/ (the first build) with build/packages/packages_report.json. The gate itself is the target:
# a glob that matches no file makes python stop with an error, which is what is wanted (never `$(wildcard ...)`, which would start an interactive interpreter on no match).
packages: build-python-environments build-node-modules
	$(PY312) gates/gate_c8_3_*.py

# The R8 worked example: two publishers answering over HTTP on this computer only, two robots, two shops, real proofs; it prints the story and writes the full transcript to build/.
# (It never prints a secret and never connects to another computer.)
demo: $(VENV_312)/$(MARKER_NAME) $(NODE_MARKER)
	$(PY312) -u tools/demonstration_r8_a_robot_is_marked_at_shop_a_and_refused_at_shop_b.py --transcript-json build/demonstration_r8_transcript.json

# The R5 "Break-Glass Seal" example (experimental): one List Publisher answering over HTTP on this computer only, two robots, a shop, a Disclosure Agent whose key is held in five shares, real
# proofs; it prints the story, the five requests with their answers and the log, and writes the full transcript to build/. (It never prints a secret and never connects to another computer.)
demo-r5: $(VENV_312)/$(MARKER_NAME) $(NODE_MARKER)
	$(PY312) -u tools/demonstration_r5_a_shop_cannot_read_the_box_and_the_disclosure_agent_opens_it_only_on_its_published_conditions.py --transcript-json build/demonstration_r5_transcript.json

provenance: build-python-environments build-node-modules
	$(PY312) tools/write_dependency_provenance.py

# Gate C8.7: a REPORT of the licences of every dependency (it reads DEPENDENCIES.lock.json, which `make provenance` writes, and the Python distributions installed in the virtualenv that runs it).
# It chooses no licence and says where the contract sentence of RC-18 is not true as it stands.
licence-report: build-python-environments
	$(PY312) tools/write_the_dependency_licence_report.py

clean:
	find build -mindepth 1 -maxdepth 1 ! -name ptau -exec rm -rf {} +

distclean:
	rm -rf build node_modules $(VENV_312) $(VENV_39)
