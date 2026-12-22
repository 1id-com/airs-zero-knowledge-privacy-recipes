"""Phase 8 gate C8.4  THE JAVASCRIPT LIBRARY RUNS IN A REAL BROWSER (Chromium), WITH THE VERDICTS OF NODE, AND MAKES A PROOF THAT PYTHON AND NODE ACCEPT.

RUN PRECONDITIONS: a Chromium (chromium-browser, chromium, google-chrome-stable or google-chrome on the path, or AIRS_ZKPR_CHROMIUM naming one), node, `npm ci` done (the gate serves
snarkjs, ffjavascript and @noble/hashes from node_modules), the parameter files of R1 (they are small and the repository carries them). No network:
the browser is started with a rule that makes every host name except 127.0.0.1 unknown, and the gate proves that the rule holds (check 2).

WHAT THE LIBRARY NEEDS: the JavaScript library is written for Node. In a browser it finds two things missing, `Buffer` and `process.env`, and imports five modules of Node (node:crypto, node:fs,
node:path, node:url, and node:os with node:child_process for the agent side). The page (tools/browser/page_that_runs_the_library_in_a_browser.html) gives the library an import map that
points those modules at small shims (tools/browser/shims_of_the_node_modules_that_the_library_imports/) and defines the two globals (tools/browser/install_the_two_node_globals...). The library
files are NOT changed and NOT copied: the server serves the very files of the repository under their repository paths.

Components under test: the eight shims; the page and its runner; the server of the gate (a Node program that serves a LIST of files and records every request); the library as it runs in the
browser (the verify functions of R1, R2, R3, R4, R5, R8 and the Level B recipe, with the real snarkjs browser build checking real Groth16 proofs); the proof of R1 made in the page.

Independent oracles: the REAL modules of Node (the same shim cases are run with Node's own Buffer, path, url, fs and crypto: the reference of the differential comparison); hashlib (SHA-2
digests); OpenSSL through the `cryptography` package and the vectors of RFC 8032 section 7.1 (Ed25519 verdicts); the vector files (the expectation of every case); the Node runner of the vectors
(tools/run_test_vectors_with_the_javascript_library.mjs: its verdict for each case); the Python and the Node verifiers (they check the presentation that the page made); /proc (the sessions,
the listening socket) and the file system (the leftovers).

Checks (all GATED, in this order):
  1. THE SHIMS ALONE: 2,255 cases (Buffer 927, SHA-2 798, random 27, timingSafeEqual 26, Ed25519 245, path 125, url 37, fs 70) are run with the real modules of Node, with the shims in Node, and with
     the shims in the page. The shims equal Node in value or in the fact of throwing (and, for fs, in the error name and code); SHA-2 equals hashlib, also at every length at which the padding of a block
     changes; Ed25519 equals OpenSSL (and RFC 8032), also for the exotic keys (x = 0 with the sign bit set, y not below the prime) and for the forms of the arguments (a text or a view as the data, a digest
     name, a key that is not a key object); the functions that the shims do not provide throw the named error; a fingerprint case tells the real modules from the shims. The reference is itself compared with the
     other oracles first. Every Node run has a time limit: a run that does not end is killed and fails this check by name. What OpenSSL says about an exotic key can differ between versions of OpenSSL, so
     a machine with another version may fail this check with a named case (DECISIONS F66).
  2. THE PAGE AND THE SERVER: five runs of the page (shims, vectors, proof, without_globals, outside_network) each posted ONE result; every request was a GET of a listed path (200) or the one
     POST; nothing outside the list was asked; together the runs asked for every listed file (the list holds nothing the page does not need); every resource came from the server's own origin;
     the browser could not reach any other host name (five were tried), the same kind of request to the server worked.
  3. THE VERDICTS: the 720 presentation cases of the eight vector files (R1, R2, R3, R4, R5, R8, Level B P-256 and RSA-2048) are run in the page; every case ran once; the verdict equals the
     expectation of the file AND the verdict of the Node runner; snarkjs of the page was asked exactly for the cases that reached the proof check, and said False exactly for the proof_invalid ones.
  4. A PROOF MADE IN THE BROWSER: the page makes an R1 presentation (witness and Groth16 proof inside the browser, with the real parameter files) in a 100-member world; the Python verifier and the
     Node verifier accept it with the nickname that the agent's own computation gives, and both refuse it for another challenge and with a changed nickname; no secret appears anywhere.
  5. THE BROWSER IS REAL: Chromium's version, a document and a window, none of the names that only Node has (require, module, process, Buffer ...) before the page defines two, WebAssembly
     modules compiled and instantiated, Web Workers available, and the library does NOT load when the two globals are missing (the exact ReferenceError), while the list of names the entry
     module exports in the page equals Node's. The global object and the `process` object of the page are read at the end of each run: the page added exactly the two globals in the two modes that
     load the library and none in the others, and its `process` has the key `env` only, with no variable in it. Chromium must have written its files into the new, empty profile folder that the gate
     gave it (a program that is not a browser, `true`, is run through the same helper and must be reported as one that did not).
  6. THE SERVER: byte-exact answers for listed paths, 404 for everything else (traversal, encoded dots, case, trailing slash, a real file that is not listed), 414, 405, one result accepted and
     a second refused, listening on 127.0.0.1 only (read from /proc/net/tcp), every request recorded.
  7. NEGATIVE CONTROLS: a SHA-256 shim that flips one octet, an Ed25519 shim that accepts everything, a library module with a syntax error, one expectation changed in a vector file, and an
     entry module that imports a path that is not in the list are served in place of the real files; each is found by the same checks, by the reason it should be. 85 more damages are planted in the
     outcomes, requests and results that the comparison functions read and in the requirements of the checks 1 to 6 (the least numbers of cases, the fingerprints of the three runs of the shim cases, the
     secret of the test member in each output, the probes of the other host names, the facts that the page shows about the browser, and four servers with one planted defect each: 90 planted defects
     in all), each found for its own reason. The numbers and texts of these controls are written out in the controls and are not read from the constants that the requirements use, so that a requirement
     that was weakened does not pass its own control.
  8. NO LEFTOVERS: a page that never answers (planted) is ended at its time limit, an exception inside the server's context ends the server, a server left alone ends itself; at the end no process of
     the sessions that the gate started, no temporary folder with its prefix and no port that it opened is left. The scanner itself is tested first: it must name a planted process, a planted folder
     and a planted port (and leave a zombie, a process that has ended and only waits to be counted, alone), and a helper that is killed must leave none of its processes. That proof is itself tried
     on eight scanners that are each blind in one way (no process, only the sessions, only the command lines, every process, a zombie counted as alive, no folder, no port, a folder always named) and on
     a planted helper whose two children do not die with it; each must be refused for the reason of its defect. The helper must also have noted the sessions of its server and of its browser and
     the port of its server (a process that the helper does not note is a process that no scan can find).

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_8_gates.py) runs them against private copies of the files with one planted defect each.

Artifact: evidence/phase_c8_4_browser_test.json
Approximate runtime: about one minute on a quiet machine (58.6 s measured on 2026-12-17; 70.7 s on 2026-12-18 with the controls of the requirements, while other jobs were running), longer when other jobs share it (a world of 100 members is built once and kept in build/test_worlds).
"""
from __future__ import annotations

import atexit
import contextlib
import copy
import hashlib
import hmac
import http.client
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import types
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_gate_helpers as phase2_helpers  # noqa: E402  (it puts python/ on the path, builds the verify calls of both languages and makes fresh challenges)
import phase2_test_world_builder as world_builder  # noqa: E402
import phase8_browser_test_gate_helpers as browser_helpers  # noqa: E402
import phase8_browser_test_shim_cases as shim_case_maker  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_scoped_nickname  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (convert_origin_and_period_text_to_scope_field_element,  # noqa: E402
                                                                                         encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import (SignedRootRecordError, create_signed_root_record,  # noqa: E402
                                                                          derive_public_key_hexadecimal_from_signing_seed_hexadecimal, trust_signed_list_roots)

NAMES_OF_THE_EIGHT_VECTOR_FILES_THAT_THE_PAGE_RUNS = (
  "r1-level-b-p256-hardware-key.json", "r1-level-b-rsa-2048-hardware-key.json", "r1-scoped-nickname-presentation.json", "r2-list-membership-property-proof.json",
  "r3-one-participation-per-hardware-unit.json", "r4-speed-limit-numbered-tickets.json", "r5-sealed-identifier-for-disclosure-agent.json", "r8-invisible-reputation-presentation.json")
RELATIVE_PATHS_OF_THE_SEVEN_RECIPE_MODULES_THAT_THE_PAGE_IMPORTS_BY_A_COMPUTED_PATH = (
  "recipes/r1-level-b-hardware-key-for-the-scoped-nickname/javascript/scoped_nickname_with_hardware_key_presentation.mjs",
  "recipes/r1-scoped-nickname-presentation/javascript/scoped_nickname_presentation.mjs",
  "recipes/r2-list-membership-property-proof/javascript/list_membership_property_proof.mjs",
  "recipes/r3-one-participation-per-hardware-unit/javascript/one_participation_per_hardware_unit.mjs",
  "recipes/r4-speed-limit-numbered-tickets/javascript/speed_limit_numbered_tickets.mjs",
  "recipes/r5-sealed-identifier-for-disclosure-agent/javascript/sealed_identifier_for_disclosure_agent.mjs",
  "recipes/r8-invisible-reputation-presentation/javascript/invisible_reputation_presentation.mjs")
RELATIVE_PATHS_OF_THE_OTHER_ENTRY_MODULES_OF_THE_PAGE = (
  "tools/browser/page_runner_that_runs_one_mode_and_posts_one_result_document.mjs", "tools/browser/tests_of_the_shims_that_run_the_same_in_node_and_in_the_browser.mjs",
  "tools/browser/implementation_of_the_shim_tests_that_uses_the_shims.mjs", "javascript/src/index.mjs", "javascript/src/core/single_use_challenge_registry.mjs",
  "javascript/src/core/signed_root_records.mjs", "javascript/src/core/signed_marks_root_records.mjs")
RELATIVE_PATH_OF_THE_PAGE_RUNNER = "tools/browser/page_runner_that_runs_one_mode_and_posts_one_result_document.mjs"
RELATIVE_PATH_OF_THE_NODE_RUNNER_OF_THE_VECTORS = "tools/run_test_vectors_with_the_javascript_library.mjs"
# the usual times are about 2 s, about 30 s and under 1 s; the limits are many times that, so that only a program that never ends is a failure
SECONDS_THAT_THE_NODE_RUNNER_OF_THE_SHIM_CASES_MAY_TAKE = 120
SECONDS_THAT_THE_NODE_RUNNER_OF_THE_VECTORS_MAY_TAKE = 600
SECONDS_THAT_THE_LISTING_OF_THE_EXPORTS_IN_NODE_MAY_TAKE = 60
RELATIVE_PATH_OF_THE_NODE_RUNNER_OF_THE_SHIM_CASES = "tools/browser/node_runner_of_the_shim_cases_with_the_real_node_or_with_the_shims.mjs"
RELATIVE_PATH_OF_THE_SHIM_FOR_NODE_CRYPTO = "tools/browser/shims_of_the_node_modules_that_the_library_imports/node_crypto_replacement_with_sha2_random_and_ed25519_verification_only.mjs"
RELATIVE_PATH_OF_THE_SHIM_FOR_ED25519 = "tools/browser/shims_of_the_node_modules_that_the_library_imports/ed25519_signature_verification_with_bigint_arithmetic_that_gives_the_verdicts_of_openssl.mjs"
RELATIVE_PATH_OF_THE_PARAMETERS_OF_R1 = "parameters/r1-scoped-nickname-presentation"
NAMES_OF_THE_KINDS_OF_SHIM_CASES_WITH_A_LIST_OF_OUTCOMES = ("buffer", "sha2", "random", "timing_safe_equal", "ed25519", "path", "url", "fs")
NAMES_OF_THE_CASE_LISTS_OF_THE_DOCUMENT_BY_KIND = {
  "buffer": "buffer_cases", "sha2": "sha2_cases", "random": "random_cases", "timing_safe_equal": "timing_safe_equal_cases", "ed25519": "ed25519_cases", "path": "path_cases", "url": "url_cases"}
NUMBER_OF_SHIM_CASES_AT_LEAST = 2250
# the lengths (in octets) of a message at which the padding of a block of SHA-2 changes (SHA-256: 64-octet blocks, 8 octets of length, so 55 | 56 and 63 | 64; SHA-384 and SHA-512: 128-octet blocks, 16 octets of
# length, so 111 | 112 and 127 | 128), the lengths of two blocks, and two long messages that the hash takes in many pieces; the cases must hold a message of each of them for each algorithm
LENGTHS_OF_A_MESSAGE_AT_WHICH_THE_PADDING_OF_A_SHA2_BLOCK_CHANGES = {
  "sha256": (55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 4096, 20000), "sha384": (111, 112, 113, 127, 128, 129, 239, 240, 255, 256, 257, 4096, 20000),
  "sha512": (111, 112, 113, 127, 128, 129, 239, 240, 255, 256, 257, 4096, 20000)}
MINIMUM_NUMBER_OF_PRESENTATION_CASES_AT_LEAST = 700
MINIMUM_NUMBER_OF_REFUSED_PRESENTATION_CASES_AT_LEAST = 150
REASON_THAT_SNARKJS_SAYING_FALSE_MUST_GIVE = "proof_invalid"
ORIGIN_OF_THE_RELYING_PARTY_OF_THE_PROOF_CHECK = "https://shop.example"
NICKNAME_PERIOD_OF_THE_PROOF_CHECK = "2026-12"
NUMBER_OF_MEMBERS_OF_THE_WORLD_OF_THE_PROOF_CHECK = 100
POSITION_OF_THE_MEMBER_WHO_PROVES = 5
ISSUED_AT_OF_THE_WORLD_OF_THE_PROOF_CHECK = 1800000000
SECONDS_A_PAGE_MAY_TAKE = 600
SECONDS_A_PLANTED_HANGING_PAGE_MAY_TAKE = 4
SECONDS_A_PLANTED_SERVER_LIVES = 2
ORDER_OF_THE_ED25519_BASE_POINT_GROUP = 2**252 + 27742317777372353535851937790883648493  # RFC 8032 section 5.1: the response scalar of a signature must be smaller
SEED_TEXT_OF_THE_OTHER_PUBLISHER_KEY = "airs-zkpr-c8-4-test-data/another-publisher-key"
NAME_OF_THE_ERROR_THAT_THE_LIBRARY_GIVES_FOR_A_SIGNED_ROOT_THAT_IS_NOT_TRUSTED = "SignedRootRecordError"
NAME_OF_THE_ERROR_THAT_THE_LIBRARY_GIVES_WITHOUT_THE_GLOBALS = "ReferenceError"
TEXT_OF_THE_ERROR_THAT_THE_LIBRARY_GIVES_WITHOUT_THE_GLOBALS = "process is not defined"
NAME_OF_THE_VERDICT_MEMBER_THAT_HOLDS_A_TIMING_AND_IS_NOT_COMPARED = "seconds_taken_not_compared"
NAMES_THAT_ONLY_NODE_HAS = ("require", "module", "exports", "__dirname", "__filename", "global", "process", "Buffer")
NAMES_OF_THE_TWO_GLOBALS_THAT_THE_PAGE_DEFINES = ["Buffer", "process"]
STATE_OF_THE_RUN: Dict[str, Any] = {"page_runs": {}}


def require(condition: bool, message: str) -> None:
  if not condition:
    raise AssertionError(message)


def collect_the_refusal_of_a_check_that_judges_with_require(function: Callable[..., Any], *arguments: Any) -> List[str]:
  """For the negative controls of a check that judges with `require` (and so stops at its first fault): the function is run on planted damage and its refusal, the message of the AssertionError, is the one
  problem that is returned; an empty list says that the function found nothing wrong."""
  try:
    function(*arguments)
  except AssertionError as refusal:
    return [str(refusal)]
  return []


# ================================================================================================================================================ what the gate keeps for all checks

def get_the_scratch_folder() -> Path:
  if "scratch_folder" not in STATE_OF_THE_RUN:
    STATE_OF_THE_RUN["scratch_folder"] = browser_helpers.make_a_temporary_folder_that_the_proof_of_no_leftovers_knows_about()
  return STATE_OF_THE_RUN["scratch_folder"]


def remove_the_scratch_folder_of_the_gate() -> None:
  folder = STATE_OF_THE_RUN.pop("scratch_folder", None)
  if folder is not None:
    shutil.rmtree(folder, ignore_errors=True)


atexit.register(remove_the_scratch_folder_of_the_gate)


def get_the_chromium_program_and_its_version() -> Tuple[str, str]:
  if "chromium" not in STATE_OF_THE_RUN:
    program = browser_helpers.find_the_chromium_program_or_none()
    require(program is not None, "no Chromium was found: put chromium-browser, chromium, google-chrome-stable or google-chrome on the path, or set AIRS_ZKPR_CHROMIUM to the program")
    STATE_OF_THE_RUN["chromium"] = (program, browser_helpers.ask_chromium_for_its_version(program))
  return STATE_OF_THE_RUN["chromium"]


def read_a_json_file(path: Path) -> Any:
  return json.loads(path.read_text(encoding="utf-8"))


def run_node_and_return_its_standard_output(arguments: Sequence[str], seconds: int = 900) -> str:
  """A node program that does not end within `seconds` is killed and is a failure of the check, with its words: found by mutation testing on 2026-12-17 (a shim whose randomInt loops forever for a
  limit that is not a number made this gate wait for the whole limit of 900 seconds and then end with a stack trace)."""
  try:
    completed = subprocess.run(["node", *arguments], capture_output=True, text=True, timeout=seconds, cwd=PROJECT_ROOT, check=False)
  except subprocess.TimeoutExpired:
    raise AssertionError(f"node {' '.join(arguments)[:200]} did not end within {seconds} seconds and was killed (a program that loops forever is a failure, not a reason to wait)")
  require(completed.returncode in (0, 1), f"node {' '.join(arguments)[:200]} ended with status {completed.returncode}: {completed.stderr[-600:]!r}")
  return completed.stdout


# ================================================================================================================================================ the files that the page may load

def get_the_files_that_the_page_may_load() -> Dict[str, Path]:
  """The whole list that the server serves, by URL path: the closure of the imports of the entry modules (relative paths and the import map), the page, the specification files, the
  verification keys, the proving files of R1 and the eight vector files. A repository file is served under its repository path."""
  if "files_that_the_page_may_load" in STATE_OF_THE_RUN:
    return STATE_OF_THE_RUN["files_that_the_page_may_load"]
  entry_files = [PROJECT_ROOT / relative for relative in RELATIVE_PATHS_OF_THE_OTHER_ENTRY_MODULES_OF_THE_PAGE + RELATIVE_PATHS_OF_THE_SEVEN_RECIPE_MODULES_THAT_THE_PAGE_IMPORTS_BY_A_COMPUTED_PATH]
  entry_files += sorted((PROJECT_ROOT / "tools" / "browser" / "shims_of_the_node_modules_that_the_library_imports").glob("*.mjs"))
  closure, specifiers_that_nobody_resolves, modules_with_computed_imports = browser_helpers.collect_the_files_that_the_modules_load_through_relative_imports_and_the_import_map(
    entry_files, browser_helpers.read_the_import_map_of_the_page())
  require(not specifiers_that_nobody_resolves, f"modules import a name that is neither a relative path nor in the import map of the page: {specifiers_that_nobody_resolves}")
  require(modules_with_computed_imports == [RELATIVE_PATH_OF_THE_PAGE_RUNNER],
          f"only the page runner may import a module by a computed path (the gate lists those modules); these modules do: {modules_with_computed_imports}")
  files_by_url_path = {browser_helpers.url_path_of_a_file_of_the_project(file): file for file in closure}
  files_by_url_path[browser_helpers.URL_PATH_OF_THE_PAGE] = PROJECT_ROOT / browser_helpers.URL_PATH_OF_THE_PAGE.lstrip("/")
  data_files = sorted((PROJECT_ROOT / "spec").glob("*.json")) + sorted(PROJECT_ROOT.glob("parameters/*/verification_key.json"))
  data_files += sorted((PROJECT_ROOT / RELATIVE_PATH_OF_THE_PARAMETERS_OF_R1).glob("*.wasm")) + sorted((PROJECT_ROOT / RELATIVE_PATH_OF_THE_PARAMETERS_OF_R1).glob("*.zkey"))
  data_files += [PROJECT_ROOT / "vectors" / name for name in NAMES_OF_THE_EIGHT_VECTOR_FILES_THAT_THE_PAGE_RUNS]
  for data_file in data_files:
    require(data_file.is_file(), f"{data_file.relative_to(PROJECT_ROOT)} is missing (the parameter files of R1 are carried by the repository: a checkout without them is damaged)")
    files_by_url_path[browser_helpers.url_path_of_a_file_of_the_project(data_file)] = data_file
  STATE_OF_THE_RUN["files_that_the_page_may_load"] = files_by_url_path
  return files_by_url_path


def get_the_paths_that_the_page_puts_into_its_memory_file_system(including_the_proving_files_of_r1: bool) -> List[str]:
  paths = [url for url in get_the_files_that_the_page_may_load() if url.startswith("/spec/") or (url.startswith("/parameters/") and url.endswith("/verification_key.json"))]
  if including_the_proving_files_of_r1:
    paths += [url for url in get_the_files_that_the_page_may_load() if url.startswith("/" + RELATIVE_PATH_OF_THE_PARAMETERS_OF_R1 + "/") and url.endswith((".wasm", ".zkey"))]
  return sorted(paths)


def make_the_planted_signed_roots(world: Any) -> List[Dict[str, Any]]:
  """Signed roots that the page must trust or refuse, with what a correct Ed25519 verification says (TEST DATA: the keys are derived from fixed texts). The record as published is trusted; every
  record whose signature, root, list version or key does not fit is refused; a record signed again with the publisher's key, or signed by another key that is trusted, is trusted."""
  record, keys = world.signed_root_record, [world.publisher_public_key_hexadecimal]
  other_seed = hashlib.sha256(SEED_TEXT_OF_THE_OTHER_PUBLISHER_KEY.encode("utf-8")).hexdigest()
  other_key = derive_public_key_hexadecimal_from_signing_seed_hexadecimal(other_seed)

  def with_one_bit_of_the_octet_of_the_signature_changed(octet_position: int) -> Dict[str, Any]:
    octets = bytearray(bytes.fromhex(record["signature"]))
    octets[octet_position] ^= 1
    return {**record, "signature": bytes(octets).hex()}

  same_fields = (record["list_name"], record["list_version"], record["entry_count"], record["issued_at"], record["tree_depth"], int(record["root"], 16))
  fields_with_another_entry_count = (record["list_name"], record["list_version"], record["entry_count"] - 1, record["issued_at"], record["tree_depth"], int(record["root"], 16))
  group_order_octets = ORDER_OF_THE_ED25519_BASE_POINT_GROUP.to_bytes(32, "little")
  return [
    {"name": "the record as published", "record": record, "trusted_publisher_public_keys_hexadecimal": keys, "expected_to_be_trusted": True},
    {"name": "one bit of the first octet of the signature changed", "record": with_one_bit_of_the_octet_of_the_signature_changed(0), "trusted_publisher_public_keys_hexadecimal": keys, "expected_to_be_trusted": False},
    {"name": "one bit of the last octet of the signature changed", "record": with_one_bit_of_the_octet_of_the_signature_changed(63), "trusted_publisher_public_keys_hexadecimal": keys, "expected_to_be_trusted": False},
    {"name": "the root changed by one", "record": {**record, "root": encode_field_element_as_wire_text(int(record["root"], 16) + 1)}, "trusted_publisher_public_keys_hexadecimal": keys, "expected_to_be_trusted": False},
    {"name": "the list version changed", "record": {**record, "list_version": record["list_version"] + 1}, "trusted_publisher_public_keys_hexadecimal": keys, "expected_to_be_trusted": False},
    {"name": "the record as published, but another key is the only trusted one", "record": record, "trusted_publisher_public_keys_hexadecimal": [other_key], "expected_to_be_trusted": False},
    {"name": "a signature of 64 zero octets", "record": {**record, "signature": "00" * 64}, "trusted_publisher_public_keys_hexadecimal": keys, "expected_to_be_trusted": False},
    {"name": "the response scalar of the signature equal to the order of the group", "record": {**record, "signature": record["signature"][:64] + group_order_octets.hex()},
     "trusted_publisher_public_keys_hexadecimal": keys, "expected_to_be_trusted": False},
    {"name": "another entry count, signed again with the key of the publisher", "record": create_signed_root_record(world.publisher_signing_seed_hexadecimal, *fields_with_another_entry_count),
     "trusted_publisher_public_keys_hexadecimal": keys, "expected_to_be_trusted": True},
    {"name": "signed by another key that is trusted as well", "record": create_signed_root_record(other_seed, *same_fields),
     "trusted_publisher_public_keys_hexadecimal": keys + [other_key], "expected_to_be_trusted": True}]


def find_the_problems_in_the_outcomes_for_the_planted_signed_roots(outcomes: Any, planted: List[Dict[str, Any]], label: str) -> List[str]:
  if not isinstance(outcomes, list) or len(outcomes) != len(planted):
    return [f"{label}: the page gave {None if not isinstance(outcomes, list) else len(outcomes)} outcomes for {len(planted)} planted signed roots"]
  problems: List[str] = []
  for outcome, item in zip(outcomes, planted):
    if outcome.get("name") != item["name"]:
      problems.append(f"{label}: an outcome is named {outcome.get('name')!r}, the planted root is {item['name']!r}")
    elif outcome.get("was_trusted") is not item["expected_to_be_trusted"]:
      problems.append(f"{label}: {item['name']}: the library {'trusted' if outcome.get('was_trusted') else 'refused'} it, a correct Ed25519 verification {'trusts' if item['expected_to_be_trusted'] else 'refuses'} it")
    elif not outcome["was_trusted"] and outcome.get("error_name") != NAME_OF_THE_ERROR_THAT_THE_LIBRARY_GIVES_FOR_A_SIGNED_ROOT_THAT_IS_NOT_TRUSTED:
      problems.append(f"{label}: {item['name']}: refused with {outcome.get('error_name')!r}, not {NAME_OF_THE_ERROR_THAT_THE_LIBRARY_GIVES_FOR_A_SIGNED_ROOT_THAT_IS_NOT_TRUSTED}")
  return problems


def trust_the_planted_signed_roots_with_the_python_library(planted: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
  outcomes = []
  for item in planted:
    try:
      trust_signed_list_roots([item["record"]], item["trusted_publisher_public_keys_hexadecimal"])
      outcomes.append({"name": item["name"], "was_trusted": True})
    except SignedRootRecordError:
      outcomes.append({"name": item["name"], "was_trusted": False, "error_name": SignedRootRecordError.__name__})
  return outcomes


def get_the_world_and_the_inputs_of_the_proof() -> Dict[str, Any]:
  if "proof_inputs" not in STATE_OF_THE_RUN:
    world = world_builder.load_or_build_test_world("c8_4_browser_test", NUMBER_OF_MEMBERS_OF_THE_WORLD_OF_THE_PROOF_CHECK, "airs-c8-4-test-list", 1, ISSUED_AT_OF_THE_WORLD_OF_THE_PROOF_CHECK)
    secret_of_the_member = world.secrets_by_position[POSITION_OF_THE_MEMBER_WHO_PROVES]  # TEST DATA: a number derived from a fixed seed text, not a secret of anybody
    challenge = phase2_helpers.make_fresh_challenge_wire_text()
    planted_signed_roots = make_the_planted_signed_roots(world)
    STATE_OF_THE_RUN["proof_inputs"] = {
      "world": world, "secret": secret_of_the_member, "challenge": challenge, "now_unix_seconds": world.issued_at + 5, "planted_signed_roots": planted_signed_roots,
      "document_for_the_page": {
        "secret_scalar_decimal_text": str(secret_of_the_member), "published_list_text": world.published_list_text, "signed_root_record": world.signed_root_record,
        "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "relying_party_origin": ORIGIN_OF_THE_RELYING_PARTY_OF_THE_PROOF_CHECK,
        "nickname_period": NICKNAME_PERIOD_OF_THE_PROOF_CHECK, "challenge": challenge, "now_unix_seconds": world.issued_at + 5,
        "planted_signed_roots": [{key: item[key] for key in ("name", "record", "trusted_publisher_public_keys_hexadecimal")} for item in planted_signed_roots]}}
  return STATE_OF_THE_RUN["proof_inputs"]


def write_the_input_files_of_a_run_and_return_them_by_url_path(mode: str) -> Dict[str, Path]:
  folder = get_the_scratch_folder() / "gate_inputs"
  folder.mkdir(exist_ok=True)
  browser_helpers.write_a_json_file(folder / "files_to_put_into_the_memory_file_system.json", {"paths": get_the_paths_that_the_page_puts_into_its_memory_file_system(mode == "proof")})
  browser_helpers.write_a_json_file(folder / "vector_files_to_run.json", {"file_names": list(NAMES_OF_THE_EIGHT_VECTOR_FILES_THAT_THE_PAGE_RUNS)})
  browser_helpers.write_a_json_file(folder / "shim_cases.json", get_the_shim_cases_and_expectations()[0])
  if mode == "proof":
    browser_helpers.write_a_json_file(folder / "proof_inputs.json", get_the_world_and_the_inputs_of_the_proof()["document_for_the_page"])
  return {"/gate_inputs/" + path.name: path for path in sorted(folder.glob("*.json"))}


def get_the_shim_cases_and_expectations() -> Tuple[dict, dict]:
  if "shim_cases" not in STATE_OF_THE_RUN:
    STATE_OF_THE_RUN["shim_cases"] = shim_case_maker.make_the_shim_cases_document()
  return STATE_OF_THE_RUN["shim_cases"]


def run_the_page_in_one_mode(mode: str, label: str = "", replacements_by_url_path: Optional[Dict[str, Path]] = None,
                             seconds_the_page_may_take: float = SECONDS_A_PAGE_MAY_TAKE) -> browser_helpers.OnePageRun:
  """The runs are kept: a check that needs a run another check made gets that one. A run with `replacements_by_url_path` serves other files in place of the listed ones (the negative controls)."""
  cache_key = (mode, label)
  if cache_key not in STATE_OF_THE_RUN["page_runs"]:
    served = dict(get_the_files_that_the_page_may_load())
    served.update(write_the_input_files_of_a_run_and_return_them_by_url_path(mode))
    served.update(replacements_by_url_path or {})
    STATE_OF_THE_RUN["page_runs"][cache_key] = browser_helpers.run_the_page_in_headless_chromium(mode, served, seconds_the_page_may_take, get_the_chromium_program_and_its_version()[0])
  return STATE_OF_THE_RUN["page_runs"][cache_key]


def require_a_result_without_a_failure_of_the_page(run: browser_helpers.OnePageRun) -> Dict[str, Any]:
  require(not run.timed_out and run.result is not None, f"mode {run.mode}: the page posted no result within its time (Chromium said: {run.chromium_output_text[-400:]!r})")
  require(run.result.get("page_format") == "airs-zkpr-browser-test-result-v1" and run.result.get("mode") == run.mode, f"mode {run.mode}: the result names another format or mode")
  require("page_failure" not in run.result, f"mode {run.mode}: the page failed: {json.dumps(run.result.get('page_failure'))[:700]}")
  return run.result


# ================================================================================================================================================ the comparison of the shim outcomes

def say_what_a_shim_case_was(document: dict, kind: str, position: int) -> str:
  case_list = document.get(NAMES_OF_THE_CASE_LISTS_OF_THE_DOCUMENT_BY_KIND.get(kind, ""), [])
  return json.dumps(case_list[position], sort_keys=True)[:160] if position < len(case_list) else f"case {position}"


def two_outcomes_have_the_same_verdict(kind: str, first: dict, second: dict) -> bool:
  """The verdict of a case is its value, or the fact that it threw. The error name and code are compared only for fs: the library reads `error.code` of file system errors (ENOENT, EEXIST,
  EACCES) and nowhere else (the other differences are listed in the evidence)."""
  if first.get("value") != second.get("value") or first.get("throws") != second.get("throws"):
    return False
  return first == second if kind == "fs" else True


def find_the_problems_in_the_shim_outcomes(document: dict, expectations: dict, reference: dict, outcomes: dict, outcomes_are_from_the_shims: bool, label: str) -> List[str]:
  """Compares `outcomes` with the reference (the real modules of Node) and with the other oracles. The reference itself is passed in as `outcomes` to be compared with the other oracles."""
  problems: List[str] = []
  for kind in NAMES_OF_THE_KINDS_OF_SHIM_CASES_WITH_A_LIST_OF_OUTCOMES:
    reference_list, found_list = reference.get(kind), outcomes.get(kind)
    if not isinstance(found_list, list) or not isinstance(reference_list, list) or len(found_list) != len(reference_list):
      problems.append(f"{label}: {kind}: the outcomes are not a list as long as the reference ({None if found_list is None else len(found_list)} against {None if reference_list is None else len(reference_list)})")
      continue
    positions_that_differ = [position for position, (expected, got) in enumerate(zip(reference_list, found_list)) if not two_outcomes_have_the_same_verdict(kind, expected, got)]
    if positions_that_differ:
      first = positions_that_differ[0]
      problems.append(f"{label}: {kind}: {len(positions_that_differ)} of {len(reference_list)} cases differ from Node; first is case {first} {say_what_a_shim_case_was(document, kind, first)}: "
                      f"Node gives {json.dumps(reference_list[first])[:120]}, this gives {json.dumps(found_list[first])[:120]}")
  sha2_outcomes = outcomes.get("sha2") if isinstance(outcomes.get("sha2"), list) else []
  expected_digests = expectations["sha2_expected_hexadecimal"]
  digests_that_differ = [position for position, (expected, outcome) in enumerate(zip(expected_digests, sha2_outcomes))
                         if (outcome.get("value") != expected if isinstance(expected, str) else (outcome.get("value") != expected.get("value") or outcome.get("throws") != expected.get("throws")))]
  if len(sha2_outcomes) != len(expected_digests) or digests_that_differ:
    problems.append(f"{label}: sha2: {len(digests_that_differ)} digests differ from hashlib ({len(sha2_outcomes)} outcomes for {len(expected_digests)} cases)"
                    + (f"; first is case {digests_that_differ[0]} {say_what_a_shim_case_was(document, 'sha2', digests_that_differ[0])}" if digests_that_differ else ""))
  ed25519_outcomes = outcomes.get("ed25519") if isinstance(outcomes.get("ed25519"), list) else []
  verdicts_of_the_other_oracles = expectations["ed25519_verdicts_of_openssl"]
  verdicts_that_differ: List[int] = []
  for position, (oracle, outcome) in enumerate(zip(verdicts_of_the_other_oracles, ed25519_outcomes)):
    oracle_verdict = oracle["verdict"]
    if oracle_verdict == shim_case_maker.VERDICT_TEXT_FOR_A_CASE_THAT_NODE_AND_THE_CRYPTOGRAPHY_PACKAGE_ANSWER_DIFFERENTLY:
      agrees = two_outcomes_have_the_same_verdict("ed25519", reference["ed25519"][position], outcome)  # Node is the reference for the one case where OpenSSL as used by Python answers otherwise
    elif oracle_verdict == "refused":
      agrees = outcome.get("throws") is True
    else:
      agrees = outcome.get("value") is oracle_verdict and outcome.get("throws") is None
    if not agrees:
      verdicts_that_differ.append(position)
  if len(ed25519_outcomes) != len(verdicts_of_the_other_oracles) or verdicts_that_differ:
    problems.append(f"{label}: ed25519: {len(verdicts_that_differ)} verdicts differ from OpenSSL and RFC 8032 ({len(ed25519_outcomes)} outcomes for {len(verdicts_of_the_other_oracles)} cases)"
                    + (f"; first is case {verdicts_that_differ[0]} {say_what_a_shim_case_was(document, 'ed25519', verdicts_that_differ[0])}" if verdicts_that_differ else ""))
  if outcomes_are_from_the_shims:
    typed_outcomes = outcomes.get("only_the_shims_have")
    if not isinstance(typed_outcomes, dict):
      problems.append(f"{label}: the outcomes of the cases that only the shims have are missing")
    else:
      named_error_outcomes = typed_outcomes.get("named_error_calls", [])
      expected_codes = expectations["typed"]["named_error_calls"]
      calls_that_differ = [position for position, code in enumerate(expected_codes)
                           if position >= len(named_error_outcomes) or not (named_error_outcomes[position].get("function_exists") is True and named_error_outcomes[position].get("threw") is True
                                                                          and named_error_outcomes[position].get("error_code") == code)]
      if len(named_error_outcomes) != len(expected_codes) or calls_that_differ:
        problems.append(f"{label}: {len(calls_that_differ)} of the {len(expected_codes)} functions that the shims do not provide do not throw the named error {shim_case_maker.NAME_OF_THE_ERROR_CODE_OF_A_FUNCTION_THAT_THE_SHIMS_DO_NOT_PROVIDE}")
      url_paths = [item.get("value") for item in typed_outcomes.get("http_url_paths", [])]
      if url_paths != expectations["typed"]["http_url_paths"]:
        problems.append(f"{label}: the paths that fileURLToPath gives for http URLs are {url_paths}, expected {expectations['typed']['http_url_paths']}")
  return problems


def count_the_throwing_cases_whose_error_name_or_code_differs_from_node(reference: dict, outcomes: dict) -> Dict[str, int]:
  """Disclosed in the evidence, not a failure: see two_outcomes_have_the_same_verdict."""
  counts: Dict[str, int] = {}
  for kind in NAMES_OF_THE_KINDS_OF_SHIM_CASES_WITH_A_LIST_OF_OUTCOMES:
    counts[kind] = sum(1 for expected, got in zip(reference[kind], outcomes[kind]) if expected.get("throws") and got.get("throws") and (expected != got))
  return {kind: count for kind, count in counts.items() if count}


def run_the_shim_cases_in_node(which_implementation: str, output_name: str) -> dict:
  """The outcomes are kept: the negative controls compare with the same reference."""
  cache_key = "outcomes_of_node_with_" + which_implementation
  if cache_key not in STATE_OF_THE_RUN:
    folder = get_the_scratch_folder()
    document, _ = get_the_shim_cases_and_expectations()
    browser_helpers.write_a_json_file(folder / "shim_cases_for_node.json", document)
    run_node_and_return_its_standard_output([RELATIVE_PATH_OF_THE_NODE_RUNNER_OF_THE_SHIM_CASES, "--implementation", which_implementation, "--cases", str(folder / "shim_cases_for_node.json"),
                                             "--output", str(folder / output_name)], seconds=SECONDS_THAT_THE_NODE_RUNNER_OF_THE_SHIM_CASES_MAY_TAKE)
    STATE_OF_THE_RUN[cache_key] = read_a_json_file(folder / output_name)
  return STATE_OF_THE_RUN[cache_key]


# ================================================================================================================================================ check 1

def require_the_number_of_shim_cases(number_of_outcomes: int) -> None:
  require(number_of_outcomes >= NUMBER_OF_SHIM_CASES_AT_LEAST, f"only {number_of_outcomes} shim cases were run; the gate demands at least {NUMBER_OF_SHIM_CASES_AT_LEAST}")


def require_the_fingerprints_of_the_three_runs(reference: dict, shims_in_node: dict, shims_in_the_browser: dict) -> None:
  """What an implementation calls itself proves nothing, so the reference is shown to BE the real modules of Node (its Buffer has a pool, its crypto a working HMAC that equals hashlib's, its path has win32)
  and the shims are shown NOT to be (in Node and in the page)."""
  fingerprint_of_the_real_modules = {"buffer_pool_size": 8192, "hmac_sha256_of_x_with_the_key_k": hmac.new(b"k", b"x", hashlib.sha256).hexdigest(), "path_has_win32": True}
  fingerprint_of_the_shims = {"buffer_pool_size": None, "hmac_sha256_of_x_with_the_key_k": "throws", "path_has_win32": False}
  require(reference.get("fingerprint_of_the_implementation") == fingerprint_of_the_real_modules,
          f"the reference run is not the real modules of Node: {reference.get('fingerprint_of_the_implementation')} (expected {fingerprint_of_the_real_modules})")
  require(shims_in_node.get("fingerprint_of_the_implementation") == fingerprint_of_the_shims, f"the run of the shims in Node is not the shims: {shims_in_node.get('fingerprint_of_the_implementation')}")
  require(shims_in_the_browser.get("fingerprint_of_the_implementation") == fingerprint_of_the_shims, f"the run of the shims in the page is not the shims: {shims_in_the_browser.get('fingerprint_of_the_implementation')}")


def check_1_the_shims_alone_or_raise(evidence: Dict[str, Any]) -> None:
  document, expectations = get_the_shim_cases_and_expectations()
  reference = run_the_shim_cases_in_node("real", "outcomes_of_real_node.json")
  shims_in_node = run_the_shim_cases_in_node("shims", "outcomes_of_the_shims_in_node.json")
  run = run_the_page_in_one_mode("shims")
  shims_in_the_browser = require_a_result_without_a_failure_of_the_page(run).get("shim_outcomes")
  require(isinstance(shims_in_the_browser, dict), "the page gave no outcomes of the shim cases")
  number_of_outcomes = sum(len(reference[kind]) for kind in NAMES_OF_THE_KINDS_OF_SHIM_CASES_WITH_A_LIST_OF_OUTCOMES)
  require_the_number_of_shim_cases(number_of_outcomes)
  lengths_of_the_messages_of_the_sha2_cases: Dict[str, set] = {}
  for sha2_case in document["sha2_cases"]:
    if all("octets_hexadecimal" in chunk for chunk in sha2_case["chunks"]):  # a message that is given as octets (the others are texts, whose length depends on their encoding)
      lengths_of_the_messages_of_the_sha2_cases.setdefault(sha2_case["algorithm"].lower(), set()).add(sum(len(chunk["octets_hexadecimal"]) // 2 for chunk in sha2_case["chunks"]))
  for algorithm, lengths_that_must_be_covered in LENGTHS_OF_A_MESSAGE_AT_WHICH_THE_PADDING_OF_A_SHA2_BLOCK_CHANGES.items():
    lengths_without_a_case = sorted(set(lengths_that_must_be_covered) - lengths_of_the_messages_of_the_sha2_cases.get(algorithm, set()))
    require(not lengths_without_a_case, f"the SHA-2 cases hold no message of {lengths_without_a_case} octets for {algorithm}, lengths at which the padding of a block changes or that take many blocks")
  problems_of_the_reference = find_the_problems_in_the_shim_outcomes(document, expectations, reference, reference, False, "the real modules of Node")
  require(not problems_of_the_reference, "the real modules of Node disagree with the other oracles (so the reference is not trusted): " + " | ".join(problems_of_the_reference[:6]))
  require(shims_in_node.get("implementation_name") != reference.get("implementation_name"), "the run with the shims in Node and the run with the real modules name the same implementation")
  require_the_fingerprints_of_the_three_runs(reference, shims_in_node, shims_in_the_browser)
  problems_in_node = find_the_problems_in_the_shim_outcomes(document, expectations, reference, shims_in_node, True, "the shims in Node")
  require(not problems_in_node, " | ".join(problems_in_node[:6]))
  problems_in_the_browser = find_the_problems_in_the_shim_outcomes(document, expectations, reference, shims_in_the_browser, True, "the shims in Chromium")
  require(not problems_in_the_browser, " | ".join(problems_in_the_browser[:6]))
  name_of_the_implementation_in_the_browser = str(shims_in_the_browser.get("implementation_name"))
  require("browser" in name_of_the_implementation_in_the_browser, f"the page says it ran {name_of_the_implementation_in_the_browser!r}, which is not a browser")
  evidence["shims"] = {
    "number_of_cases_by_kind": {kind: len(reference[kind]) for kind in NAMES_OF_THE_KINDS_OF_SHIM_CASES_WITH_A_LIST_OF_OUTCOMES},
    "number_of_cases_in_total": number_of_outcomes, "number_of_functions_that_the_shims_do_not_provide_and_that_threw_the_named_error": len(expectations["typed"]["named_error_calls"]),
    "throwing_cases_whose_error_name_or_code_differs_from_node_not_compared_except_for_fs": {
      "shims_in_node": count_the_throwing_cases_whose_error_name_or_code_differs_from_node(reference, shims_in_node),
      "shims_in_chromium": count_the_throwing_cases_whose_error_name_or_code_differs_from_node(reference, shims_in_the_browser)},
    "number_of_ed25519_cases_where_the_cryptography_package_and_node_differ_and_node_is_the_reference": sum(
      1 for oracle in expectations["ed25519_verdicts_of_openssl"] if oracle["verdict"] == shim_case_maker.VERDICT_TEXT_FOR_A_CASE_THAT_NODE_AND_THE_CRYPTOGRAPHY_PACKAGE_ANSWER_DIFFERENTLY),
    "seconds_of_the_page_run": round(run.seconds_taken, 1)}
  print(f"      {number_of_outcomes} cases: the shims equal the real modules of Node in Node and in Chromium; the digests equal hashlib; the Ed25519 verdicts equal OpenSSL; "
        f"{len(expectations['typed']['named_error_calls'])} missing functions throw the named error")


# ================================================================================================================================================ check 2

def find_the_problems_in_the_requests_of_a_run(run: browser_helpers.OnePageRun, paths_that_may_be_asked_for: Sequence[str]) -> List[str]:
  problems: List[str] = []
  gets = [request for request in run.requests if request["method"] == "GET"]
  posts = [request for request in run.requests if request["method"] == "POST"]
  others = [request for request in run.requests if request["method"] not in ("GET", "POST")]
  if others:
    problems.append(f"mode {run.mode}: requests with another method than GET and POST: {[request['method'] for request in others][:5]}")
  if len(posts) != 1 or posts[0]["status"] != 200 or posts[0]["url"] != "/result":
    problems.append(f"mode {run.mode}: expected ONE POST to /result answered 200, the server saw {[(request['url'], request['status']) for request in posts][:5]}")
  not_found = [request["url"] for request in gets if request["status"] != 200]
  if not_found:
    problems.append(f"mode {run.mode}: {len(not_found)} GET requests were not answered 200 (the page asked for something that is not in the list or not served): {not_found[:5]}")
  asked_for = [request["url"].split("?")[0] for request in gets]
  paths_in_the_list = set(paths_that_may_be_asked_for)
  outside_the_list = sorted({path for path in asked_for if path not in paths_in_the_list})
  if outside_the_list:
    problems.append(f"mode {run.mode}: the page asked for paths that are not in the list: {outside_the_list[:5]}")
  return problems


def require_the_probes_of_the_run_with_the_outside_network(outside: dict, server_port: int) -> List[dict]:
  """The page of the mode `outside_network` asks for the server of the gate (which must be reached) and for five other host names (none may be reached). Returns the probes of the other host names."""
  require(outside["probe_of_the_server_of_the_gate"]["was_reached"] is True and outside["probe_of_the_server_of_the_gate"]["status"] == 200,
          f"the request to the server of the gate itself did not work: {outside['probe_of_the_server_of_the_gate']}")
  probes = outside["probes_of_other_host_names"]
  require(len(probes) >= 5, f"only {len(probes)} other host names were tried")
  require(probes[0]["address"] == f"http://localhost:{server_port}{browser_helpers.URL_PATH_OF_THE_PAGE}",
          f"the first probe must ask for the server of the gate itself under the name localhost (the one probe that a missing rule lets through on a machine without a network): {probes[0]['address']}")
  require(all(probe["was_reached"] is False for probe in probes), f"the browser reached a host that is not the server of the gate: {[probe for probe in probes if probe['was_reached']]}")
  return probes


def check_2_the_page_and_the_server_or_raise(evidence: Dict[str, Any]) -> None:
  modes = ("shims", "vectors", "proof", "without_globals", "outside_network")
  runs = {mode: run_the_page_in_one_mode(mode) for mode in modes}
  listed_paths = set(get_the_files_that_the_page_may_load()) | {"/gate_inputs/" + name for name in (
    "files_to_put_into_the_memory_file_system.json", "vector_files_to_run.json", "shim_cases.json", "proof_inputs.json")}
  paths_asked_for_by_any_run: set = set()
  summary: Dict[str, Any] = {}
  for mode, run in runs.items():
    result = require_a_result_without_a_failure_of_the_page(run)
    problems = find_the_problems_in_the_requests_of_a_run(run, sorted(listed_paths))
    require(not problems, " | ".join(problems))
    paths_asked_for_by_any_run |= {request["url"].split("?")[0] for request in run.requests if request["method"] == "GET"}
    page_origin = f"http://127.0.0.1:{run.server_port}"
    require(result["browser"]["page_origin"] == page_origin, f"mode {mode}: the page says its origin is {result['browser']['page_origin']!r}, the server of the gate listens at {page_origin!r}")
    origins_that_may_appear = [page_origin] if mode != "outside_network" else [page_origin, f"http://localhost:{run.server_port}"] + [
      probe_origin for probe_origin in ("http://example.com", "https://example.org", "http://localhost", "http://no-such-host.invalid")]
    require(set(result["origins_of_the_resource_timing_entries"]) <= set(origins_that_may_appear) and page_origin in result["origins_of_the_resource_timing_entries"],
            f"mode {mode}: the browser loaded resources from {result['origins_of_the_resource_timing_entries']}, not only from {page_origin}")
    summary[mode] = {"number_of_requests": len(run.requests), "seconds": round(run.seconds_taken, 1), "number_of_resource_timing_entries": result["number_of_resource_timing_entries"]}
  files_that_no_run_asked_for = sorted(path for path in get_the_files_that_the_page_may_load() if path not in paths_asked_for_by_any_run)
  require(not files_that_no_run_asked_for, f"{len(files_that_no_run_asked_for)} listed files were asked for by no run (the list holds files that the page does not need): {files_that_no_run_asked_for[:5]}")
  probes = require_the_probes_of_the_run_with_the_outside_network(runs["outside_network"].result, runs["outside_network"].server_port)
  evidence["page_and_server"] = {
    "runs": summary, "number_of_listed_files": len(get_the_files_that_the_page_may_load()), "number_of_distinct_paths_asked_for": len(paths_asked_for_by_any_run),
    "other_host_names_tried_and_not_reached": [probe["address"] for probe in probes], "every_resource_came_from_the_origin_of_the_server_of_the_gate": True}
  print(f"      five runs, each posted one result; {len(get_the_files_that_the_page_may_load())} files listed and each asked for by some run; 0 requests outside the list or answered other than 200; "
        f"{len(probes)} other host names not reached, the server of the gate reached")


# ================================================================================================================================================ check 3

def get_the_expectations_of_the_vector_files() -> Dict[Tuple[str, str, str], dict]:
  if "expectations_of_the_vector_files" not in STATE_OF_THE_RUN:
    found: Dict[Tuple[str, str, str], dict] = {}
    for file_name in NAMES_OF_THE_EIGHT_VECTOR_FILES_THAT_THE_PAGE_RUNS:
      document = read_a_json_file(PROJECT_ROOT / "vectors" / file_name)
      for sequence in document["presentation_vectors"]["sequences"]:
        for one_case in sequence["cases"]:
          key = (document["recipe_directory"], sequence["name"], one_case["name"])
          require(key not in found, f"{file_name}: two cases have the same recipe, sequence and name {key}")
          found[key] = one_case["expected"]
    STATE_OF_THE_RUN["expectations_of_the_vector_files"] = found
  return STATE_OF_THE_RUN["expectations_of_the_vector_files"]


def get_the_verdicts_of_the_node_runner() -> Dict[Tuple[str, str, str], dict]:
  if "verdicts_of_the_node_runner" not in STATE_OF_THE_RUN:
    report_path = get_the_scratch_folder() / "report_of_the_node_runner_of_the_vectors.json"
    output = run_node_and_return_its_standard_output([RELATIVE_PATH_OF_THE_NODE_RUNNER_OF_THE_VECTORS, *[str(PROJECT_ROOT / "vectors" / name) for name in NAMES_OF_THE_EIGHT_VECTOR_FILES_THAT_THE_PAGE_RUNS],
                                                      "--report-file", str(report_path)], seconds=SECONDS_THAT_THE_NODE_RUNNER_OF_THE_VECTORS_MAY_TAKE)
    require(re.search(r"VECTORS \(JavaScript library\): \d+ cases, 0 mismatches", output) is not None, f"the Node runner of the vectors did not end with 0 mismatches: {output[-300:]!r}")
    report = read_a_json_file(report_path)
    STATE_OF_THE_RUN["verdicts_of_the_node_runner"] = {(item["file"], item["sequence"], item["case"]): item["verdict"] for item in report["cases"] if item["kind"] == "presentation"}
  return STATE_OF_THE_RUN["verdicts_of_the_node_runner"]


def remove_the_timing_from_a_verdict(verdict: dict) -> dict:
  return {member: value for member, value in verdict.items() if member != NAME_OF_THE_VERDICT_MEMBER_THAT_HOLDS_A_TIMING_AND_IS_NOT_COMPARED}


def find_the_problems_in_the_verdicts_of_a_vector_run(page_result: Optional[dict], label: str, expected_by_key: Dict[Tuple[str, str, str], dict],
                                                      node_verdict_by_key: Dict[Tuple[str, str, str], dict]) -> List[str]:
  if page_result is None:
    return [f"{label}: the page posted no result"]
  if "page_failure" in page_result:
    return [f"{label}: the page failed: {json.dumps(page_result['page_failure'])[:400]}"]
  cases = page_result.get("cases")
  if not isinstance(cases, list) or not cases:
    return [f"{label}: the page reported no cases"]
  problems: List[str] = []
  seen_keys: set = set()
  for one_case in cases:
    key = (one_case.get("file"), one_case.get("sequence"), one_case.get("case"))
    name_of_the_case = f"{key[0]} / {key[1][:50] if isinstance(key[1], str) else key[1]} / {key[2]}"
    if key in seen_keys:
      problems.append(f"{label}: the page ran {name_of_the_case} twice")
    seen_keys.add(key)
    if key not in expected_by_key:
      problems.append(f"{label}: the page ran a case that is in no vector file: {name_of_the_case}")
      continue
    expected, verdict = expected_by_key[key], remove_the_timing_from_a_verdict(one_case.get("verdict") or {})
    if one_case.get("expected") != expected:
      problems.append(f"{label}: {name_of_the_case}: the expectation that the page ran with, {json.dumps(one_case.get('expected'))[:100]}, is not the one of the file, {json.dumps(expected)[:100]}")
    members_that_differ = sorted(member for member in expected if member not in verdict or verdict[member] != expected[member])
    if members_that_differ:
      problems.append(f"{label}: {name_of_the_case}: expected {json.dumps(expected)[:120]}, the browser gave {json.dumps(verdict)[:120]}")
    if sorted(one_case.get("members_that_differ", [])) != members_that_differ:
      problems.append(f"{label}: {name_of_the_case}: the page's own list of differing members {one_case.get('members_that_differ')} is not the gate's {members_that_differ}")
    if key in node_verdict_by_key and remove_the_timing_from_a_verdict(node_verdict_by_key[key]) != verdict:
      problems.append(f"{label}: {name_of_the_case}: Node gave {json.dumps(node_verdict_by_key[key])[:120]}, the browser gave {json.dumps(verdict)[:120]}")
  missing = sorted(set(expected_by_key) - seen_keys)
  if missing:
    problems.append(f"{label}: the page did not run {len(missing)} of the {len(expected_by_key)} cases of the vector files; first is {missing[0][0]} / {missing[0][2]}")
  files_run = {item.get("file_name"): item.get("number_of_cases") for item in page_result.get("vector_files_run", [])}
  for file_name in NAMES_OF_THE_EIGHT_VECTOR_FILES_THAT_THE_PAGE_RUNS:
    number_in_the_file = sum(len(sequence["cases"]) for sequence in read_a_json_file(PROJECT_ROOT / "vectors" / file_name)["presentation_vectors"]["sequences"])
    if files_run.get(file_name) != number_in_the_file:
      problems.append(f"{label}: the page says it ran {files_run.get(file_name)} cases of {file_name}, the file has {number_in_the_file}")
  verdicts_of_snarkjs_that_were_false_with_another_reason: List[str] = []
  cases_with_the_wrong_number_of_snarkjs_verdicts: List[str] = []
  number_of_snarkjs_verdicts = 0
  for one_case in cases:
    verdicts_of_snarkjs = one_case.get("verdicts_of_snarkjs_for_this_case", [])
    number_of_snarkjs_verdicts += len(verdicts_of_snarkjs)
    reason, is_valid = (one_case.get("verdict") or {}).get("reason_for_rejection"), (one_case.get("verdict") or {}).get("is_valid")
    if is_valid is True and verdicts_of_snarkjs != [True]:
      cases_with_the_wrong_number_of_snarkjs_verdicts.append(f"{one_case.get('case')} (accepted, snarkjs said {verdicts_of_snarkjs})")
    if reason == REASON_THAT_SNARKJS_SAYING_FALSE_MUST_GIVE and verdicts_of_snarkjs != [False]:
      cases_with_the_wrong_number_of_snarkjs_verdicts.append(f"{one_case.get('case')} ({reason}, snarkjs said {verdicts_of_snarkjs})")
    if False in verdicts_of_snarkjs and reason != REASON_THAT_SNARKJS_SAYING_FALSE_MUST_GIVE:
      verdicts_of_snarkjs_that_were_false_with_another_reason.append(f"{one_case.get('case')} ({reason})")
    if len(verdicts_of_snarkjs) > 1:
      cases_with_the_wrong_number_of_snarkjs_verdicts.append(f"{one_case.get('case')} (snarkjs was asked {len(verdicts_of_snarkjs)} times)")
  if cases_with_the_wrong_number_of_snarkjs_verdicts:
    problems.append(f"{label}: {len(cases_with_the_wrong_number_of_snarkjs_verdicts)} cases have the wrong snarkjs verdicts; first {cases_with_the_wrong_number_of_snarkjs_verdicts[0]}")
  if verdicts_of_snarkjs_that_were_false_with_another_reason:
    problems.append(f"{label}: snarkjs said False but the reason is not {REASON_THAT_SNARKJS_SAYING_FALSE_MUST_GIVE}: {verdicts_of_snarkjs_that_were_false_with_another_reason[:3]}")
  if page_result.get("total_number_of_groth16_verifications_by_snarkjs") != number_of_snarkjs_verdicts:
    problems.append(f"{label}: the page counts {page_result.get('total_number_of_groth16_verifications_by_snarkjs')} snarkjs verifications, the cases hold {number_of_snarkjs_verdicts}")
  return problems


def require_the_number_of_presentation_cases_and_of_refusals(number_of_cases: int, number_of_refusals: int) -> None:
  require(number_of_cases >= MINIMUM_NUMBER_OF_PRESENTATION_CASES_AT_LEAST, f"only {number_of_cases} presentation cases; the gate demands at least {MINIMUM_NUMBER_OF_PRESENTATION_CASES_AT_LEAST}")
  require(number_of_refusals >= MINIMUM_NUMBER_OF_REFUSED_PRESENTATION_CASES_AT_LEAST, f"only {number_of_refusals} refusals; the gate demands at least {MINIMUM_NUMBER_OF_REFUSED_PRESENTATION_CASES_AT_LEAST}")


def check_3_the_verdicts_of_the_presentation_cases_or_raise(evidence: Dict[str, Any]) -> None:
  expected_by_key = get_the_expectations_of_the_vector_files()
  node_verdicts = get_the_verdicts_of_the_node_runner()
  require(set(node_verdicts) == set(expected_by_key), "the Node runner and the vector files do not name the same cases")
  run = run_the_page_in_one_mode("vectors")
  result = require_a_result_without_a_failure_of_the_page(run)
  problems = find_the_problems_in_the_verdicts_of_a_vector_run(result, "the page", expected_by_key, node_verdicts)
  require(not problems, f"{len(problems)} problems; " + " | ".join(problems[:5]))
  number_of_cases = len(expected_by_key)
  refusals = [one_case for one_case in result["cases"] if one_case["verdict"]["is_valid"] is False]
  require_the_number_of_presentation_cases_and_of_refusals(number_of_cases, len(refusals))
  reasons: Dict[str, int] = {}
  for one_case in refusals:
    reasons[one_case["verdict"]["reason_for_rejection"]] = reasons.get(one_case["verdict"]["reason_for_rejection"], 0) + 1
  files_run = {item["file_name"]: item["number_of_cases"] for item in result["vector_files_run"]}
  evidence["verdicts"] = {
    "number_of_presentation_cases": number_of_cases, "number_of_cases_by_vector_file": files_run, "number_of_accepted_cases": number_of_cases - len(refusals), "number_of_refused_cases": len(refusals),
    "number_of_refusals_by_reason": dict(sorted(reasons.items())), "total_number_of_groth16_verifications_by_snarkjs_in_the_page": result["total_number_of_groth16_verifications_by_snarkjs"],
    "number_of_cases_where_snarkjs_said_false": sum(1 for one_case in result["cases"] if False in one_case["verdicts_of_snarkjs_for_this_case"]),
    "seconds_of_the_page_run": round(run.seconds_taken, 1)}
  print(f"      {number_of_cases} cases in {len(files_run)} files: every case ran once, its verdict equals the file and Node's ({len(refusals)} refusals for {len(reasons)} reasons, {number_of_cases - len(refusals)} accepted); "
        f"snarkjs checked {result['total_number_of_groth16_verifications_by_snarkjs']} proofs")


# ================================================================================================================================================ check 4

def require_that_the_secret_is_in_none_of_the_outputs(scanned_texts: Dict[str, str], forms_of_the_secret: List[str]) -> None:
  """The forms are written in lower case; the text is lower-cased, so a form that is written in upper case in an output (hexadecimal) is found too."""
  for name, text in scanned_texts.items():
    for form in forms_of_the_secret:
      require(form not in text.lower(), f"the secret of the test member appears in {name}")


def check_4_a_proof_made_in_the_browser_or_raise(evidence: Dict[str, Any]) -> None:
  inputs = get_the_world_and_the_inputs_of_the_proof()
  world, secret, challenge = inputs["world"], inputs["secret"], inputs["challenge"]
  run = run_the_page_in_one_mode("proof")
  result = require_a_result_without_a_failure_of_the_page(run)
  presentation = result["presentation"]
  require(presentation.get("challenge") == challenge, "the presentation that the page made does not carry the challenge that the gate gave it")
  expected_nickname = encode_field_element_as_wire_text(compute_scoped_nickname(convert_origin_and_period_text_to_scope_field_element(
    ORIGIN_OF_THE_RELYING_PARTY_OF_THE_PROOF_CHECK, NICKNAME_PERIOD_OF_THE_PROOF_CHECK), secret))
  require(presentation.get("nickname") == expected_nickname, "the nickname in the presentation of the page is not the one that the agent's own computation gives")
  require(result["verdict_of_the_page_for_its_own_presentation"] == {"is_valid": True, "reason_for_rejection": None, "nickname": expected_nickname},
          f"the page's own verification of its presentation: {result['verdict_of_the_page_for_its_own_presentation']}")
  require(result["verdicts_of_snarkjs_when_the_page_verified_it"] == [True], f"snarkjs in the page gave {result['verdicts_of_snarkjs_when_the_page_verified_it']} for the presentation")
  another_challenge = phase2_helpers.make_fresh_challenge_wire_text()
  require(another_challenge != challenge, "two fresh challenges are equal")
  presentation_with_a_changed_nickname = dict(presentation)
  presentation_with_a_changed_nickname["nickname"] = encode_field_element_as_wire_text((int(presentation["nickname"], 16) + 1) % (2**253))
  cases = [{"name": "the presentation made in the browser", "presentation": presentation, "expected_challenge": challenge},
           {"name": "the same presentation against another challenge", "presentation": presentation, "expected_challenge": another_challenge},
           {"name": "the same presentation with a changed nickname", "presentation": presentation_with_a_changed_nickname, "expected_challenge": challenge}]
  options = {"relying_party_origin": ORIGIN_OF_THE_RELYING_PARTY_OF_THE_PROOF_CHECK, "nickname_period": NICKNAME_PERIOD_OF_THE_PROOF_CHECK, "maximum_root_age_in_seconds": 86400,
             "minimum_list_size": 100, "now_unix_seconds": inputs["now_unix_seconds"]}
  verdicts_by_language: Dict[str, List[dict]] = {}
  for language, verify_cases in (("Python", phase2_helpers.verify_cases_in_python), ("Node", phase2_helpers.verify_cases_in_javascript)):
    outcomes = verify_cases("scoped-nickname-presentation", options, cases, [world.signed_root_record], [world.publisher_public_key_hexadecimal], use_one_registry_for_all_cases=False)
    verdicts_by_language[language] = [outcome["result"] for outcome in outcomes]
    accepted, another, changed = verdicts_by_language[language]
    require(accepted["is_valid"] is True and accepted["nickname"] == expected_nickname, f"{language} did not accept the presentation made in the browser with the agent's nickname: {accepted}")
    require(another["is_valid"] is False and another["reason_for_rejection"] == "challenge_mismatch", f"{language} did not refuse it for another challenge with challenge_mismatch: {another}")
    require(changed["is_valid"] is False and changed["reason_for_rejection"] == "proof_invalid", f"{language} did not refuse the changed nickname with proof_invalid: {changed}")
  planted = inputs["planted_signed_roots"]
  outcomes_of_python_for_the_planted_roots = trust_the_planted_signed_roots_with_the_python_library(planted)
  problems_of_python = find_the_problems_in_the_outcomes_for_the_planted_signed_roots(outcomes_of_python_for_the_planted_roots, planted, "the Python library")
  require(not problems_of_python, "the Python library (OpenSSL) does not give the verdicts that the gate expects for its planted signed roots: " + " | ".join(problems_of_python[:4]))
  problems_of_the_page = find_the_problems_in_the_outcomes_for_the_planted_signed_roots(result.get("outcomes_of_trusting_the_planted_signed_roots"), planted, "the page")
  require(not problems_of_the_page, " | ".join(problems_of_the_page[:4]))
  scanned_texts = {"the result of the page": run.result_text or "", "the output of Chromium": run.chromium_output_text, "the requests that the server saw": json.dumps(run.requests)}
  forms_of_the_secret = [str(secret), format(secret, "x"), encode_field_element_as_wire_text(secret)]
  require_that_the_secret_is_in_none_of_the_outputs(scanned_texts, forms_of_the_secret)
  evidence["proof_made_in_the_browser"] = {
    "relying_party_origin": ORIGIN_OF_THE_RELYING_PARTY_OF_THE_PROOF_CHECK, "nickname_period": NICKNAME_PERIOD_OF_THE_PROOF_CHECK, "number_of_members_of_the_list": NUMBER_OF_MEMBERS_OF_THE_WORLD_OF_THE_PROOF_CHECK,
    "seconds_the_page_took_to_make_the_presentation": result["seconds_to_create_the_presentation"], "nickname": expected_nickname,
    "verdicts_of_python": verdicts_by_language["Python"], "verdicts_of_node": verdicts_by_language["Node"],
    "planted_signed_roots_and_whether_the_page_trusted_them": {outcome["name"]: outcome["was_trusted"] for outcome in result["outcomes_of_trusting_the_planted_signed_roots"]},
    "number_of_calls_of_each_webassembly_function_in_the_page": result["number_of_calls_of_each_webassembly_function_in_the_page"]}
  print(f"      the page made an R1 presentation in {result['seconds_to_create_the_presentation']} s; Python and Node accept it (nickname {expected_nickname[:14]}...), "
        f"refuse it for another challenge (challenge_mismatch) and with a changed nickname (proof_invalid); the page trusts or refuses {len(planted)} planted signed roots as OpenSSL does; the secret is in no output")


# ================================================================================================================================================ check 5

def read_the_names_that_the_entry_module_exports_in_node() -> List[str]:
  output = run_node_and_return_its_standard_output(["--input-type=module", "-e", 'import * as library from "./javascript/src/index.mjs"; process.stdout.write(JSON.stringify(Object.keys(library).sort()));'], seconds=SECONDS_THAT_THE_LISTING_OF_THE_EXPORTS_IN_NODE_MAY_TAKE)
  return json.loads(output)


NAME_OF_THE_USER_AGENT_THAT_THE_EXTRA_FLAGS_CONTROL_GIVES_THE_BROWSER = "AirsZkprExtraFlagControl/1"


def prove_that_the_environment_names_the_browser_and_gives_it_extra_flags(program: str) -> Dict[str, Any]:
  """The environment variables are the only way a person (or the CI workflow, which passes --no-sandbox) changes how the browser is started, so each is shown to work: the variable that names the program
  is honoured (and a name that is not an executable gives no browser), and a flag in the other variable reaches Chromium (a run with --user-agent shows it in what the page reports). The flag that the control
  adds goes AFTER the flags that the variable already held, which stay (DECISIONS F78: the run with the flag of the workflow, --no-sandbox, must still be able to start the browser)."""
  name_of_the_variable_for_the_program = browser_helpers.ENVIRONMENT_VARIABLE_THAT_NAMES_THE_CHROMIUM_PROGRAM
  name_of_the_variable_for_the_flags = browser_helpers.ENVIRONMENT_VARIABLE_THAT_HOLDS_EXTRA_FLAGS_FOR_CHROMIUM
  kept = {name: os.environ.get(name) for name in (name_of_the_variable_for_the_program, name_of_the_variable_for_the_flags)}
  try:
    os.environ[name_of_the_variable_for_the_program] = program
    require(browser_helpers.find_the_chromium_program_or_none() == program, "the variable that names the browser program is not honoured")
    os.environ[name_of_the_variable_for_the_program] = str(PROJECT_ROOT / "a_program_that_does_not_exist")
    require(browser_helpers.find_the_chromium_program_or_none() is None, "a name that is not an executable gave a browser program")
    del os.environ[name_of_the_variable_for_the_program]
    # The flags of this control are ADDED to the flags that the environment already holds (DECISIONS F78). They used to REPLACE them, so when the environment held the flag that the CI workflow passes
    # (--no-sandbox, without which the browser of the hosted runner does not start: Ubuntu 24.04 does not let an unprivileged browser make its sandbox, and a browser run as root refuses to start
    # without it) this one run of the browser started without it and failed here, the only check of eight to fail, in a container of Ubuntu 24.04 that reproduced the job "the browser test".
    flags_that_the_environment_held_before_this_control = (kept[name_of_the_variable_for_the_flags] or "").split()
    flags_that_this_control_adds = [f"--user-agent={NAME_OF_THE_USER_AGENT_THAT_THE_EXTRA_FLAGS_CONTROL_GIVES_THE_BROWSER}", "--lang=en-US"]
    os.environ[name_of_the_variable_for_the_flags] = " ".join(flags_that_the_environment_held_before_this_control + flags_that_this_control_adds)
    require(browser_helpers.read_the_extra_flags_for_chromium_from_the_environment() == flags_that_the_environment_held_before_this_control + flags_that_this_control_adds,
            "the extra flags are not read from their variable as a list separated by spaces")
    run = run_the_page_in_one_mode("without_globals", "extra_flags_control")
    user_agent_reported = require_a_result_without_a_failure_of_the_page(run)["browser"]["user_agent"]
    require(user_agent_reported == NAME_OF_THE_USER_AGENT_THAT_THE_EXTRA_FLAGS_CONTROL_GIVES_THE_BROWSER, f"an extra flag did not reach the browser: the user agent that the page reports is {user_agent_reported!r}")
  finally:
    for name, value in kept.items():
      if value is None:
        os.environ.pop(name, None)
      else:
        os.environ[name] = value
  return {"the_variable_that_names_the_program_is_honoured": True, "an_extra_flag_reached_the_browser": True, "user_agent_that_the_page_reported_for_the_extra_flag": NAME_OF_THE_USER_AGENT_THAT_THE_EXTRA_FLAGS_CONTROL_GIVES_THE_BROWSER}


def require_the_facts_that_one_run_of_the_page_shows_about_the_browser(mode: str, result: dict, the_new_profile_folder_was_used_by_chromium: bool, major_version_of_chromium: str, version_text: str) -> None:
  browser = result["browser"]
  require("HeadlessChrome/" + major_version_of_chromium + "." in browser["user_agent"], f"mode {mode}: the user agent {browser['user_agent']!r} does not match the Chromium {version_text!r} that was started")
  require(browser["has_a_document_and_a_window"] is True, f"mode {mode}: the page has no document and window")
  require(the_new_profile_folder_was_used_by_chromium is True, f"mode {mode}: Chromium wrote nothing into the new, empty profile folder that the test gave it, so it ran in some other profile")
  require(browser["web_assembly_is_available"] is True and browser["workers_are_available"] is True, f"mode {mode}: WebAssembly or Web Workers are not available in the browser")
  types_of_the_names = browser["types_of_the_names_that_only_node_has_before_the_page_defines_anything"]
  require(sorted(types_of_the_names) == sorted(NAMES_THAT_ONLY_NODE_HAS) and all(value == "undefined" for value in types_of_the_names.values()),
          f"mode {mode}: a name that only Node has existed in the page before the page defined anything: {types_of_the_names}")
  # what the page ADDED to the global object, read from the global object itself at the start and at the end of the run (not from a list that the page keeps about itself): the two globals in the
  # two modes that load the library, and nothing at all in the others. A page that also defined `require` or `crypto` would hide a missing import from the library.
  names_added = result["names_added_to_the_global_object_since_the_page_started"]
  names_that_may_be_added = NAMES_OF_THE_TWO_GLOBALS_THAT_THE_PAGE_DEFINES if mode in ("vectors", "proof") else []
  require(names_added == sorted(names_that_may_be_added), f"mode {mode}: the global object of the page gained {names_added}; it may gain exactly {sorted(names_that_may_be_added)}")
  # what the `process` of the page holds, read from the object itself at the end of the run: an object whose only key is `env`, and an `env` without any variable, in the two modes that load the library, and no
  # `process` in the others. A variable in `env` would change where the library looks for its files (found by the planted defect that gives it one: the library falls back to its own place when an override
  # names a folder that holds nothing, so no verdict shows it).
  keys_that_the_process_object_must_hold = ["env"] if mode in ("vectors", "proof") else None
  keys_that_the_environment_of_the_process_object_must_hold = [] if mode in ("vectors", "proof") else None
  keys_of_the_process_object = result["keys_of_the_process_object_at_the_end_of_the_run"]
  keys_of_its_environment = result["keys_of_the_environment_of_the_process_object_at_the_end_of_the_run"]
  require(keys_of_the_process_object == keys_that_the_process_object_must_hold and keys_of_its_environment == keys_that_the_environment_of_the_process_object_must_hold,
          f"mode {mode}: the process object of the page holds {keys_of_the_process_object} and its environment {keys_of_its_environment}; they must hold {keys_that_the_process_object_must_hold} and {keys_that_the_environment_of_the_process_object_must_hold}")
  if mode in ("vectors", "proof"):
    require(result["globals_defined_by_the_page"] == NAMES_OF_THE_TWO_GLOBALS_THAT_THE_PAGE_DEFINES, f"mode {mode}: the page defined {result['globals_defined_by_the_page']}, not exactly {NAMES_OF_THE_TWO_GLOBALS_THAT_THE_PAGE_DEFINES}")
    calls = result["number_of_calls_of_each_webassembly_function_in_the_page"]
    require(calls["compile"] >= 1 and calls["instantiate"] >= 1, f"mode {mode}: no WebAssembly module was compiled and instantiated in the page ({calls})")


def prove_that_a_program_that_is_not_a_browser_is_not_reported_as_a_browser_that_used_the_profile() -> Dict[str, Any]:
  """The flag `the_new_profile_folder_was_used_by_chromium` is the proof that the browser ran in the new profile that the test gave it and not in the profile of the person who runs the test. A real
  browser always writes into its profile, so a helper that said True for every run would pass every real run. A program that is not a browser (`true`: it ends at once and writes nothing) is run through
  the same helper: the flag must be False, the run must be reported as timed out, the page must have posted nothing, and the server must have seen no request."""
  program_that_is_not_a_browser = shutil.which("true")
  require(program_that_is_not_a_browser is not None, "the program `true` is not on the path, so the control with a program that is not a browser cannot run")
  run = browser_helpers.run_the_page_in_headless_chromium("shims", {"/listed.json": PROJECT_ROOT / "spec" / "error_codes.json"}, 10, program_that_is_not_a_browser)
  require(run.the_new_profile_folder_was_used_by_chromium is False, "a program that is not a browser and writes nothing was reported as a browser that used the new profile folder")
  require(run.timed_out is True and run.result is None, "a program that is not a browser was reported as a browser that posted a result")
  require(run.requests == [], f"the server saw requests from a program that is not a browser: {run.requests[:3]}")
  return {"program": program_that_is_not_a_browser, "the_new_profile_folder_was_used_by_chromium": False, "timed_out": True, "number_of_requests_seen_by_the_server": 0}


def check_5_the_browser_is_real_or_raise(evidence: Dict[str, Any]) -> None:
  program, version_text = get_the_chromium_program_and_its_version()
  version_found = re.search(r"(\d+)\.\d+\.\d+\.\d+", version_text)
  require(version_found is not None, f"the version text of Chromium is not understood: {version_text!r}")
  facts: Dict[str, Any] = {}
  for mode in ("shims", "vectors", "proof", "without_globals", "outside_network"):
    run = run_the_page_in_one_mode(mode)
    result = require_a_result_without_a_failure_of_the_page(run)
    require_the_facts_that_one_run_of_the_page_shows_about_the_browser(mode, result, run.the_new_profile_folder_was_used_by_chromium, version_found.group(1), version_text)
    browser = result["browser"]
    facts[mode] = {"user_agent": browser["user_agent"], "page_is_a_secure_context": browser["page_is_a_secure_context"], "webassembly_calls": result.get("number_of_calls_of_each_webassembly_function_in_the_page")}
  without = require_a_result_without_a_failure_of_the_page(run_the_page_in_one_mode("without_globals"))
  problem = without.get("problem_when_loading_without_the_globals") or {}
  require(without.get("the_library_loaded_without_the_globals") is False and problem.get("name") == NAME_OF_THE_ERROR_THAT_THE_LIBRARY_GIVES_WITHOUT_THE_GLOBALS
          and TEXT_OF_THE_ERROR_THAT_THE_LIBRARY_GIVES_WITHOUT_THE_GLOBALS in str(problem.get("message")),
          f"without the two globals the library must fail with {NAME_OF_THE_ERROR_THAT_THE_LIBRARY_GIVES_WITHOUT_THE_GLOBALS}: {TEXT_OF_THE_ERROR_THAT_THE_LIBRARY_GIVES_WITHOUT_THE_GLOBALS}; the page says {without}")
  names_in_node = read_the_names_that_the_entry_module_exports_in_node()
  names_in_the_page = require_a_result_without_a_failure_of_the_page(run_the_page_in_one_mode("vectors"))["names_exported_by_the_library_entry_module"]
  require(sorted(names_in_the_page) == names_in_node and len(names_in_node) >= 40, f"the entry module exports {len(names_in_the_page)} names in the page and {len(names_in_node)} in Node; they differ: "
          f"{sorted(set(names_in_node) ^ set(names_in_the_page))[:6]}")
  evidence_of_the_environment_variables = prove_that_the_environment_names_the_browser_and_gives_it_extra_flags(program)
  evidence_of_the_program_that_is_not_a_browser = prove_that_a_program_that_is_not_a_browser_is_not_reported_as_a_browser_that_used_the_profile()
  evidence["real_browser"] = {
    "the_environment_variables_of_the_test": evidence_of_the_environment_variables, "a_program_that_is_not_a_browser": evidence_of_the_program_that_is_not_a_browser, "chromium_program": Path(program).name, "chromium_version_text": version_text, "extra_flags_that_the_environment_gave_to_chromium": browser_helpers.read_the_extra_flags_for_chromium_from_the_environment(),
    "facts_by_mode": facts, "the_library_without_the_two_globals": {"error": problem.get("name"), "message": problem.get("message")},
    "number_of_names_exported_by_the_entry_module_in_page_and_in_node": len(names_in_node)}
  print(f"      {version_text.split(' Built')[0]}; no Node-only name in any run; WebAssembly instantiated; without Buffer and process.env: {problem.get('name')}: {problem.get('message')}; "
        f"the entry module exports the same {len(names_in_node)} names in the page and in Node")


# ================================================================================================================================================ check 6

def read_the_listening_address_of_a_port(port: int) -> Optional[str]:
  """The local address of a socket in the state LISTEN, read from the table of the kernel; None if there is none."""
  for table in ("/proc/net/tcp", "/proc/net/tcp6"):
    for line in Path(table).read_text(encoding="utf-8").splitlines()[1:]:
      fields = line.split()
      address_text, port_text = fields[1].split(":")
      if int(port_text, 16) == port and fields[3] == "0A":
        return ".".join(str(int(address_text[position:position + 2], 16)) for position in (6, 4, 2, 0)) if len(address_text) == 8 else "ipv6:" + address_text
  return None


def ask_the_server(port: int, method: str, path: str, body: Optional[bytes] = None) -> Tuple[int, Dict[str, str], bytes]:
  connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
  try:
    connection.request(method, path, body=body)
    response = connection.getresponse()
    return response.status, {name.lower(): value for name, value in response.getheaders()}, response.read()
  finally:
    connection.close()


def require_the_right_answers_of_a_server(path_of_the_server_program: Optional[Path]) -> Dict[str, Any]:
  """Asks a server (the server of the project when `path_of_the_server_program` is None; a copy with one planted defect for a negative control) for every kind of path and method, and requires the right
  answer to each. Returns what it saw."""
  folder = get_the_scratch_folder()
  small_module, small_wasm, small_key = folder / "small_module.mjs", folder / "small.wasm", folder / "small.zkey"
  small_module.write_text("export const answer = 42;\n", encoding="utf-8")
  small_wasm.write_bytes(b"\0asm\1\0\0\0")
  small_key.write_bytes(bytes(range(256)) * 3)
  listed = {"/listed/module.mjs": small_module, "/listed/file.json": PROJECT_ROOT / "spec" / "error_codes.json", "/listed/code.wasm": small_wasm, "/listed/key.zkey": small_key,
            "/listed/page.html": PROJECT_ROOT / browser_helpers.URL_PATH_OF_THE_PAGE.lstrip("/")}
  expected_types = {"/listed/module.mjs": "text/javascript", "/listed/file.json": "application/json", "/listed/code.wasm": "application/wasm", "/listed/key.zkey": "application/octet-stream",
                    "/listed/page.html": "text/html; charset=utf-8"}
  number_of_requests_made = 0
  with browser_helpers.ServerThatServesAListOfFilesAndRecordsEveryRequest(listed, path_of_the_server_program=path_of_the_server_program) as server:
    listening_address = read_the_listening_address_of_a_port(server.port)
    require(listening_address == "127.0.0.1", f"the server listens at {listening_address!r}, it must listen at 127.0.0.1 only")
    for path, file in listed.items():
      status, headers, body = ask_the_server(server.port, "GET", path)
      number_of_requests_made += 1
      require(status == 200 and body == file.read_bytes(), f"GET {path}: status {status}, the body is not the bytes of {file.name}")
      require(headers.get("content-type") == expected_types[path], f"GET {path}: content type {headers.get('content-type')!r}, expected {expected_types[path]!r}")
      require(headers.get("cache-control") == "no-store" and headers.get("x-content-type-options") == "nosniff", f"GET {path}: the headers cache-control and x-content-type-options are {headers}")
    status_with_a_query, _, _ = ask_the_server(server.port, "GET", "/listed/module.mjs?mode=shims")
    number_of_requests_made += 1
    require(status_with_a_query == 200, f"a listed path with a query string was answered {status_with_a_query}, not 200")
    refused_paths = ["/", "/listed", "/listed/module.mjs/", "/LISTED/MODULE.MJS", "/listed//module.mjs", "/../etc/passwd", "/listed/../listed/module.mjs", "/%2e%2e/etc/passwd", "/listed/%2e%2e/listed/module.mjs",
                     "/Makefile", "/spec/error_codes.json", "/etc/passwd", "/listed/module.mjs%00.json", "/%6Cisted/module.mjs"]  # the last one is a listed path with one letter written as %6C: a server that decodes before it looks up would serve it
    for path in refused_paths:
      status, _, _ = ask_the_server(server.port, "GET", path)
      number_of_requests_made += 1
      require(status == 404, f"GET {path} (not in the list) was answered {status}, not 404")
    for length_of_the_address, expected_status in ((2000, 404), (2001, 414), (2002, 414)):  # the longest address that is answered is 2000 characters (it is not in the list: 404), one more is refused (414)
      status, _, _ = ask_the_server(server.port, "GET", "/" + "a" * (length_of_the_address - 1))
      number_of_requests_made += 1
      require(status == expected_status, f"an address of {length_of_the_address} characters was answered {status}, not {expected_status}")
    for method in ("PUT", "DELETE", "OPTIONS", "HEAD", "PATCH"):
      status, _, _ = ask_the_server(server.port, method, "/listed/module.mjs")
      number_of_requests_made += 1
      require(status == 405, f"{method} was answered {status}, not 405")
    status, _, _ = ask_the_server(server.port, "POST", "/listed/module.mjs", b"x")
    number_of_requests_made += 1
    require(status == 404, f"a POST to a path other than /result was answered {status}, not 404")
    require(server.read_the_result_text_or_none() is None, "the server holds a result before the page posted one")
    status, _, _ = ask_the_server(server.port, "POST", "/result", b'{"first": true}')
    number_of_requests_made += 1
    require(status == 200 and server.read_the_result_text_or_none() == '{"first": true}', f"the first POST to /result was answered {status} or its body was not kept")
    status, _, _ = ask_the_server(server.port, "POST", "/result", b'{"second": true}')
    number_of_requests_made += 1
    require(status == 409 and server.read_the_result_text_or_none() == '{"first": true}', f"the second POST to /result was answered {status} or it replaced the first result")
    log = server.read_the_requests_that_the_server_has_answered()
    require(len(log) == number_of_requests_made, f"the server recorded {len(log)} requests, the gate made {number_of_requests_made}")
    require(all(set(item) == {"method", "url", "status", "bytes_sent"} and len(item["url"]) <= 200 for item in log), "a record of the request log has other members than method, url, status, bytes_sent or a url longer than 200 characters")
    statuses = sorted({item["status"] for item in log})
    require(statuses == [200, 404, 405, 409, 414], f"the statuses in the request log are {statuses}")
  return {"listening_address": listening_address, "number_of_requests_made_and_recorded": number_of_requests_made, "statuses_seen": statuses, "number_of_refused_paths_tried": len(refused_paths),
          "number_of_listed_paths": len(listed)}


def check_6_the_server_or_raise(evidence: Dict[str, Any]) -> None:
  seen = require_the_right_answers_of_a_server(None)
  evidence["server"] = {"listening_address": seen["listening_address"], "number_of_requests_made_and_recorded": seen["number_of_requests_made_and_recorded"], "statuses_seen": seen["statuses_seen"],
                        "number_of_refused_paths_tried": seen["number_of_refused_paths_tried"]}
  print(f"      listens at {seen['listening_address']} only; {seen['number_of_listed_paths']} listed paths answered with their bytes and types; {seen['number_of_refused_paths_tried']} unlisted paths 404; 414; 405 for 5 methods; "
        f"one result kept, the second refused (409); all {seen['number_of_requests_made_and_recorded']} requests recorded")


# ================================================================================================================================================ check 7

def make_a_copy_of_a_file_with_one_text_replaced(relative_path: str, old_text: str, new_text: str, copy_name: str) -> Path:
  original = (PROJECT_ROOT / relative_path).read_text(encoding="utf-8")
  require(original.count(old_text) == 1, f"{relative_path}: the text to replace for the control {copy_name} must appear exactly once; it appears {original.count(old_text)} times")
  folder = get_the_scratch_folder() / "controls"
  folder.mkdir(exist_ok=True)
  copy_path = folder / copy_name
  copy_path.write_text(original.replace(old_text, new_text), encoding="utf-8")
  return copy_path


def make_a_copy_of_a_vector_file_with_one_expectation_changed(file_name: str, name_of_the_case: str, member: str, new_value: Any, copy_name: str) -> Tuple[Path, str]:
  document = read_a_json_file(PROJECT_ROOT / "vectors" / file_name)
  found = [one_case for sequence in document["presentation_vectors"]["sequences"] for one_case in sequence["cases"] if one_case["name"] == name_of_the_case]
  require(len(found) == 1, f"{file_name}: the case {name_of_the_case!r} must exist exactly once, it exists {len(found)} times")
  require(found[0]["expected"].get(member) != new_value, f"{file_name}: the control would not change the expectation of {name_of_the_case!r}")
  found[0]["expected"][member] = new_value
  folder = get_the_scratch_folder() / "controls"
  folder.mkdir(exist_ok=True)
  browser_helpers.write_a_json_file(folder / copy_name, document)
  return folder / copy_name, document["recipe_directory"]


def find_the_position_of_the_first_outcome_that_is(outcomes_of_one_kind: List[dict], wanted: Callable[[dict], bool]) -> int:
  for position, outcome in enumerate(outcomes_of_one_kind):
    if wanted(outcome):
      return position
  raise AssertionError("the planted-damage controls need an outcome of a kind that the cases do not hold")


def run_the_planted_damage_through_the_comparison_of_the_shim_outcomes(document: dict, expectations: dict, reference: dict, outcomes_of_the_shims_in_node: dict,
                                                                       record_the_control: Callable[[str, List[str], str], None]) -> int:
  """Planted damage fed straight to find_the_problems_in_the_shim_outcomes (no browser): each kind of damage that the comparison exists to find, each found for its own reason. The comparison with
  Node is switched off for the damages that only the other oracles (hashlib, OpenSSL and RFC 8032, the typed expectations) can see: the planted outcomes then serve as their own reference."""
  def problems_of(change: Callable[[dict], None], compare_with_node: bool) -> List[str]:
    planted = copy.deepcopy(outcomes_of_the_shims_in_node)
    change(planted)
    return find_the_problems_in_the_shim_outcomes(document, expectations, reference if compare_with_node else planted, planted, True, "planted")

  require(not find_the_problems_in_the_shim_outcomes(document, expectations, reference, outcomes_of_the_shims_in_node, True, "unchanged"), "the comparison of the shim outcomes finds a problem in the outcomes of the shims in Node")
  verdicts_of_the_oracle = [item["verdict"] for item in expectations["ed25519_verdicts_of_openssl"]]
  position_of_a_signature_that_is_valid = verdicts_of_the_oracle.index(True)
  position_of_a_signature_that_is_not_valid = verdicts_of_the_oracle.index(False)
  position_of_a_signature_that_is_refused = verdicts_of_the_oracle.index("refused")
  position_of_a_signature_on_which_node_is_the_reference = verdicts_of_the_oracle.index(shim_case_maker.VERDICT_TEXT_FOR_A_CASE_THAT_NODE_AND_THE_CRYPTOGRAPHY_PACKAGE_ANSWER_DIFFERENTLY)
  position_of_a_buffer_case_with_a_value = find_the_position_of_the_first_outcome_that_is(reference["buffer"], lambda outcome: "value" in outcome)
  position_of_a_buffer_case_that_throws = find_the_position_of_the_first_outcome_that_is(reference["buffer"], lambda outcome: outcome.get("throws") is True)
  position_of_an_fs_case_that_throws_enoent = find_the_position_of_the_first_outcome_that_is(reference["fs"], lambda outcome: outcome.get("throws") is True and outcome.get("error_code") == "ENOENT")
  position_of_a_sha2_case_with_a_digest = find_the_position_of_the_first_outcome_that_is(reference["sha2"], lambda outcome: isinstance(outcome.get("value"), str))
  position_of_a_sha2_case_that_throws = find_the_position_of_the_first_outcome_that_is(reference["sha2"], lambda outcome: outcome.get("throws") is True)
  position_of_a_random_case_with_a_value = find_the_position_of_the_first_outcome_that_is(reference["random"], lambda outcome: "value" in outcome)

  def with_the_throws_member_taken_out(outcome: dict) -> dict:
    return {member: value for member, value in outcome.items() if member != "throws"}

  def with_the_opposite_verdict_of(outcome: dict) -> dict:
    return {"value": False} if outcome.get("value") is True else {"value": True}

  def change_buffer_value(planted: dict) -> None:
    planted["buffer"][position_of_a_buffer_case_with_a_value]["value"] = {"planted": True}

  def change_buffer_throws(planted: dict) -> None:
    planted["buffer"][position_of_a_buffer_case_that_throws] = with_the_throws_member_taken_out(planted["buffer"][position_of_a_buffer_case_that_throws])

  def change_fs_error_code(planted: dict) -> None:
    planted["fs"][position_of_an_fs_case_that_throws_enoent]["error_code"] = "ENOTDIR"

  def change_random_value(planted: dict) -> None:
    planted["random"][position_of_a_random_case_with_a_value]["value"] = {"planted": True}

  def drop_the_last_buffer_outcome(planted: dict) -> None:
    planted["buffer"].pop()

  def drop_the_path_outcomes(planted: dict) -> None:
    del planted["path"]

  def change_a_digest(planted: dict) -> None:
    planted["sha2"][position_of_a_sha2_case_with_a_digest]["value"] = "00" * 32

  def make_the_digest_case_that_must_throw_answer_with_a_value(planted: dict) -> None:
    planted["sha2"][position_of_a_sha2_case_that_throws] = {"value": "00" * 32}

  def make_a_valid_signature_not_valid(planted: dict) -> None:
    planted["ed25519"][position_of_a_signature_that_is_valid] = {"value": False}

  def make_a_signature_that_is_not_valid_valid(planted: dict) -> None:
    planted["ed25519"][position_of_a_signature_that_is_not_valid] = {"value": True}

  def make_a_signature_that_is_refused_answer_false(planted: dict) -> None:
    planted["ed25519"][position_of_a_signature_that_is_refused] = {"value": False}

  def give_the_opposite_of_node_where_node_is_the_reference(planted: dict) -> None:
    planted["ed25519"][position_of_a_signature_on_which_node_is_the_reference] = with_the_opposite_verdict_of(reference["ed25519"][position_of_a_signature_on_which_node_is_the_reference])

  def make_a_function_that_is_not_provided_not_exist(planted: dict) -> None:
    planted["only_the_shims_have"]["named_error_calls"][0]["function_exists"] = False

  def make_a_function_that_is_not_provided_not_throw(planted: dict) -> None:
    planted["only_the_shims_have"]["named_error_calls"][0]["threw"] = False

  def give_a_function_that_is_not_provided_another_error_code(planted: dict) -> None:
    planted["only_the_shims_have"]["named_error_calls"][0]["error_code"] = "ENOENT"

  def drop_the_last_call_of_a_function_that_is_not_provided(planted: dict) -> None:
    planted["only_the_shims_have"]["named_error_calls"].pop()

  def change_the_path_of_an_http_url(planted: dict) -> None:
    planted["only_the_shims_have"]["http_url_paths"][0]["value"] = "/planted"

  def take_the_outcomes_that_only_the_shims_have_away(planted: dict) -> None:
    planted["only_the_shims_have"] = None

  plants = [
    ("a buffer case with another value", change_buffer_value, True, "cases differ from Node"),
    ("a buffer case that threw in Node and does not say so", change_buffer_throws, True, "cases differ from Node"),
    ("an fs case with another error code", change_fs_error_code, True, "cases differ from Node"),
    ("a random case with another value", change_random_value, True, "cases differ from Node"),
    ("a list of buffer outcomes one shorter than the reference", drop_the_last_buffer_outcome, True, "not a list as long as the reference"),
    ("no outcomes of the path cases at all", drop_the_path_outcomes, True, "not a list as long as the reference"),
    ("a SHA-2 digest that hashlib does not give", change_a_digest, False, "digests differ from hashlib"),
    ("a SHA-2 case that must throw and gives a value", make_the_digest_case_that_must_throw_answer_with_a_value, False, "digests differ from hashlib"),
    ("a valid Ed25519 signature called not valid", make_a_valid_signature_not_valid, False, "verdicts differ from OpenSSL and RFC 8032"),
    ("an Ed25519 signature that is not valid called valid", make_a_signature_that_is_not_valid_valid, False, "verdicts differ from OpenSSL and RFC 8032"),
    ("an Ed25519 case that OpenSSL refuses (throws for) answered with false", make_a_signature_that_is_refused_answer_false, False, "verdicts differ from OpenSSL and RFC 8032"),
    ("the opposite of Node where Node is the reference of the verdict", give_the_opposite_of_node_where_node_is_the_reference, True, "verdicts differ from OpenSSL and RFC 8032"),
    ("a function that is not provided and does not exist", make_a_function_that_is_not_provided_not_exist, False, "do not throw the named error"),
    ("a function that is not provided and does not throw", make_a_function_that_is_not_provided_not_throw, False, "do not throw the named error"),
    ("a function that is not provided and throws another error code", give_a_function_that_is_not_provided_another_error_code, False, "do not throw the named error"),
    ("one call of a function that is not provided missing", drop_the_last_call_of_a_function_that_is_not_provided, False, "do not throw the named error"),
    ("an http URL whose path is not the one expected", change_the_path_of_an_http_url, False, "the paths that fileURLToPath gives for http URLs"),
    ("the outcomes of the cases that only the shims have taken away", take_the_outcomes_that_only_the_shims_have_away, False, "the outcomes of the cases that only the shims have are missing")]
  for name, change, compare_with_node, text_that_a_problem_must_hold in plants:
    record_the_control("planted outcomes: " + name, problems_of(change, compare_with_node), text_that_a_problem_must_hold)
  # the policy of the comparison, stated as a control too: the error code of a throwing case is NOT compared, except for fs (the library reads the code of the errors of fs only)
  def change_buffer_error_code(planted: dict) -> None:
    planted["buffer"][position_of_a_buffer_case_that_throws]["error_code"] = "ERR_PLANTED"
  require(not problems_of(change_buffer_error_code, True), "the comparison of the shim outcomes compares the error code of a throwing buffer case; the policy of the gate is that only the fs cases are compared with it")
  return len(plants) + 1


def run_the_planted_damage_through_the_comparison_of_the_requests(record_the_control: Callable[[str, List[str], str], None]) -> int:
  listed = ["/a.mjs", "/b.json", "/page.html", "/gate_inputs/one.json"]
  good = [{"method": "GET", "url": "/page.html?mode=shims", "status": 200, "bytes_sent": 10}, {"method": "GET", "url": "/a.mjs", "status": 200, "bytes_sent": 10},
          {"method": "POST", "url": "/result", "status": 200, "bytes_sent": 8}]
  require(not find_the_problems_in_the_requests_of_a_run(types.SimpleNamespace(mode="planted", requests=good), listed), "the comparison of the requests finds a problem in requests that are right")
  post = {"method": "POST", "url": "/result", "status": 200, "bytes_sent": 8}
  plants = [
    ("a PUT request", good + [{"method": "PUT", "url": "/a.mjs", "status": 405, "bytes_sent": 0}], "another method than GET and POST"),
    ("two POSTs", good + [dict(post, status=409)], "expected ONE POST to /result answered 200"),
    ("no POST", good[:2], "expected ONE POST to /result answered 200"),
    ("a POST that was answered 409", good[:2] + [dict(post, status=409)], "expected ONE POST to /result answered 200"),
    ("a POST to another path", good[:2] + [dict(post, url="/b.json")], "expected ONE POST to /result answered 200"),
    ("a GET that was answered 404", good + [{"method": "GET", "url": "/c.mjs", "status": 404, "bytes_sent": 5}], "were not answered 200"),
    ("a GET of a path that is not in the list, answered 200", good + [{"method": "GET", "url": "/c.mjs", "status": 200, "bytes_sent": 5}], "paths that are not in the list")]
  for name, requests, text_that_a_problem_must_hold in plants:
    record_the_control("planted requests: " + name, find_the_problems_in_the_requests_of_a_run(types.SimpleNamespace(mode="planted", requests=requests), listed), text_that_a_problem_must_hold)
  return len(plants)


def run_the_planted_damage_through_the_comparison_of_the_vector_verdicts(page_result: dict, expected_by_key: Dict[Tuple[str, str, str], dict], node_verdicts: Dict[Tuple[str, str, str], dict],
                                                                         record_the_control: Callable[[str, List[str], str], None]) -> int:
  require(not find_the_problems_in_the_verdicts_of_a_vector_run(page_result, "unchanged", expected_by_key, node_verdicts), "the comparison of the vector verdicts finds a problem in the result of the page")
  cases = page_result["cases"]
  position_of_an_accepted_case = next(position for position, one_case in enumerate(cases) if one_case["verdict"].get("is_valid") is True)
  position_of_a_case_refused_by_snarkjs = next(position for position, one_case in enumerate(cases) if one_case["verdict"].get("reason_for_rejection") == REASON_THAT_SNARKJS_SAYING_FALSE_MUST_GIVE)
  position_of_a_case_refused_before_snarkjs = next(position for position, one_case in enumerate(cases)
                                                   if one_case["verdict"].get("is_valid") is False and one_case["verdict"].get("reason_for_rejection") != REASON_THAT_SNARKJS_SAYING_FALSE_MUST_GIVE
                                                   and not one_case["verdicts_of_snarkjs_for_this_case"])

  def key_of(one_case: dict) -> Tuple[str, str, str]:
    return (one_case["file"], one_case["sequence"], one_case["case"])

  def damaged(change: Callable[[dict], None]) -> List[str]:
    planted = copy.deepcopy(page_result)
    change(planted)
    return find_the_problems_in_the_verdicts_of_a_vector_run(planted, "planted", expected_by_key, node_verdicts)

  def flip_the_validity_and_say_so(planted: dict) -> None:
    one_case = planted["cases"][position_of_an_accepted_case]
    one_case["verdict"]["is_valid"] = False
    one_case["members_that_differ"] = ["is_valid"]

  def say_that_a_member_differs_without_a_difference(planted: dict) -> None:
    planted["cases"][position_of_an_accepted_case]["members_that_differ"] = ["is_valid"]

  def run_a_case_with_another_expectation(planted: dict) -> None:
    planted["cases"][position_of_an_accepted_case]["expected"] = {**planted["cases"][position_of_an_accepted_case]["expected"], "planted_member": 1}

  def make_snarkjs_say_false_for_an_accepted_case(planted: dict) -> None:
    planted["cases"][position_of_an_accepted_case]["verdicts_of_snarkjs_for_this_case"] = [False]

  def make_snarkjs_say_true_for_a_case_that_it_refused(planted: dict) -> None:
    planted["cases"][position_of_a_case_refused_by_snarkjs]["verdicts_of_snarkjs_for_this_case"] = [True]

  def make_snarkjs_say_false_for_another_reason(planted: dict) -> None:
    planted["cases"][position_of_a_case_refused_before_snarkjs]["verdicts_of_snarkjs_for_this_case"] = [False]

  def ask_snarkjs_twice_for_a_case_that_was_refused_before_snarkjs(planted: dict) -> None:
    # (a case that is neither accepted nor refused as proof_invalid, so that only the rule "snarkjs is asked at most once for a case" can find it; the total is kept right)
    planted["cases"][position_of_a_case_refused_before_snarkjs]["verdicts_of_snarkjs_for_this_case"] = [True, True]
    planted["total_number_of_groth16_verifications_by_snarkjs"] += 2

  def change_the_total_number_of_snarkjs_verifications(planted: dict) -> None:
    planted["total_number_of_groth16_verifications_by_snarkjs"] += 1

  def drop_a_case(planted: dict) -> None:
    del planted["cases"][position_of_an_accepted_case]

  def say_the_name_of_a_case_that_no_file_holds(planted: dict) -> None:
    planted["cases"][position_of_an_accepted_case]["case"] = "a case that no vector file holds"

  node_verdicts_with_another_verdict = dict(node_verdicts)
  node_verdicts_with_another_verdict[key_of(cases[position_of_an_accepted_case])] = {**node_verdicts[key_of(cases[position_of_an_accepted_case])], "is_valid": False}
  plants = [
    ("a case that ran twice", lambda planted: planted["cases"].append(copy.deepcopy(planted["cases"][0])), "twice"),
    ("a case that no vector file holds", say_the_name_of_a_case_that_no_file_holds, "that is in no vector file"),
    ("a case that did not run", drop_a_case, "did not run 1 of the"),
    # (the text is that of the comparison with the FILE only: the comparison with Node also says "the browser gave", so that text would be found even if the comparison with the file were gone)
    ("a verdict that is not the expected one, and the page says so", flip_the_validity_and_say_so, ": expected {"),
    ("the page lists a differing member that does not differ", say_that_a_member_differs_without_a_difference, "the page's own list of differing members"),
    ("a case that the page ran with another expectation than the file's", run_a_case_with_another_expectation, "the expectation that the page ran with"),
    ("a vector file for which the page counts one case more than it ran", lambda planted: planted["vector_files_run"][0].update(number_of_cases=planted["vector_files_run"][0]["number_of_cases"] + 1), "the page says it ran"),
    ("snarkjs said false for an accepted case", make_snarkjs_say_false_for_an_accepted_case, "cases have the wrong snarkjs verdicts"),
    ("snarkjs said true for a case refused as proof_invalid", make_snarkjs_say_true_for_a_case_that_it_refused, "cases have the wrong snarkjs verdicts"),
    ("snarkjs asked twice for one case", ask_snarkjs_twice_for_a_case_that_was_refused_before_snarkjs, "snarkjs was asked 2 times"),
    ("snarkjs said false for a case refused for another reason", make_snarkjs_say_false_for_another_reason, "snarkjs said False but the reason is not"),
    ("a total number of snarkjs verifications that the cases do not hold", change_the_total_number_of_snarkjs_verifications, "the page counts"),
    ("a page that reported no cases", lambda planted: planted.update(cases=[]), "the page reported no cases"),
    ("a page that failed", lambda planted: planted.update(page_failure={"name": "Error", "message": "planted"}), "the page failed")]
  for name, change, text_that_a_problem_must_hold in plants:
    record_the_control("planted vector result: " + name, damaged(change), text_that_a_problem_must_hold)
  record_the_control("planted vector result: the verdict of Node is another than the browser's", find_the_problems_in_the_verdicts_of_a_vector_run(page_result, "planted", expected_by_key, node_verdicts_with_another_verdict), "Node gave")
  record_the_control("planted vector result: no result at all", find_the_problems_in_the_verdicts_of_a_vector_run(None, "planted", expected_by_key, node_verdicts), "the page posted no result")
  return len(plants) + 2


def run_the_planted_damage_through_the_comparison_of_the_planted_signed_roots(planted_roots: List[Dict[str, Any]], record_the_control: Callable[[str, List[str], str], None]) -> int:
  def outcome_that_is_right(item: Dict[str, Any]) -> Dict[str, Any]:
    return {"name": item["name"], "was_trusted": True} if item["expected_to_be_trusted"] else {"name": item["name"], "was_trusted": False, "error_name": NAME_OF_THE_ERROR_THAT_THE_LIBRARY_GIVES_FOR_A_SIGNED_ROOT_THAT_IS_NOT_TRUSTED}
  right = [outcome_that_is_right(item) for item in planted_roots]
  require(not find_the_problems_in_the_outcomes_for_the_planted_signed_roots(right, planted_roots, "planted"), "the comparison of the outcomes for the planted signed roots finds a problem in outcomes that are right")
  position_of_a_root_that_must_be_trusted = next(position for position, item in enumerate(planted_roots) if item["expected_to_be_trusted"])
  position_of_a_root_that_must_be_refused = next(position for position, item in enumerate(planted_roots) if not item["expected_to_be_trusted"])

  def damaged(change: Callable[[List[Dict[str, Any]]], None]) -> List[Dict[str, Any]]:
    outcomes = copy.deepcopy(right)
    change(outcomes)
    return outcomes

  plants = [
    ("a root that must be trusted and was refused", damaged(lambda outcomes: outcomes[position_of_a_root_that_must_be_trusted].update(was_trusted=False, error_name=NAME_OF_THE_ERROR_THAT_THE_LIBRARY_GIVES_FOR_A_SIGNED_ROOT_THAT_IS_NOT_TRUSTED)), "the library refused it"),
    ("a root that must be refused and was trusted", damaged(lambda outcomes: outcomes[position_of_a_root_that_must_be_refused].update(was_trusted=True)), "the library trusted it"),
    ("a root that was refused with another error", damaged(lambda outcomes: outcomes[position_of_a_root_that_must_be_refused].update(error_name="TypeError")), "refused with"),
    ("an outcome with another name", damaged(lambda outcomes: outcomes[0].update(name="another name")), "an outcome is named"),
    ("one outcome too few", right[:-1], "outcomes for"),
    ("no list of outcomes", None, "the page gave None outcomes")]
  for name, outcomes, text_that_a_problem_must_hold in plants:
    record_the_control("planted outcomes for the signed roots: " + name, find_the_problems_in_the_outcomes_for_the_planted_signed_roots(outcomes, planted_roots, "planted"), text_that_a_problem_must_hold)
  return len(plants)


def run_the_planted_damage_through_the_requirements_on_numbers_fingerprints_secrets_probes_browser_facts_and_the_server(record_the_control: Callable[[str, List[str], str], None]) -> int:
  """The checks 1 to 6 judge the live world with `require`, one requirement after another. Each requirement is given here the damage that it exists to find (the live world cannot be made to hold it): too few cases,
  the fingerprint of the wrong implementation, a secret in an output, a browser that reached the outside, a page that shows a fact of a browser that is not the browser of the test, and a server with one planted
  defect. The numbers and the texts of these controls are written out here on purpose and are not read from the constants that the requirements use: a requirement that was weakened (a limit lowered to 0, a
  condition made always true) would otherwise pass its own control."""
  refusal_of = collect_the_refusal_of_a_check_that_judges_with_require
  number_of_damages = 0

  def plant(name: str, refusal: List[str], text_that_the_refusal_must_hold: str) -> None:
    nonlocal number_of_damages
    record_the_control(name, refusal, text_that_the_refusal_must_hold)
    number_of_damages += 1

  # (a) the least number of shim cases (check 1) and of presentation cases and refusals (check 3): one less than the least is refused, the least is accepted
  require(not refusal_of(require_the_number_of_shim_cases, 2250), "the requirement on the number of shim cases refuses 2250 cases, the least that it must accept")
  plant("planted number of shim cases: 2249", refusal_of(require_the_number_of_shim_cases, 2249), "only 2249 shim cases")
  require(not refusal_of(require_the_number_of_presentation_cases_and_of_refusals, 700, 150), "the requirement on the numbers of presentation cases and refusals refuses 700 cases with 150 refusals, the least that it must accept")
  plant("planted number of presentation cases: 699", refusal_of(require_the_number_of_presentation_cases_and_of_refusals, 699, 150), "only 699 presentation cases")
  plant("planted number of refusals: 149", refusal_of(require_the_number_of_presentation_cases_and_of_refusals, 700, 149), "only 149 refusals")
  # (b) the fingerprints of the three runs of the shim cases (check 1)
  fingerprint_of_the_real_modules = {"buffer_pool_size": 8192, "hmac_sha256_of_x_with_the_key_k": hmac.new(b"k", b"x", hashlib.sha256).hexdigest(), "path_has_win32": True}
  fingerprint_of_the_shims = {"buffer_pool_size": None, "hmac_sha256_of_x_with_the_key_k": "throws", "path_has_win32": False}
  run_of_the_real_modules, run_of_the_shims = {"fingerprint_of_the_implementation": fingerprint_of_the_real_modules}, {"fingerprint_of_the_implementation": fingerprint_of_the_shims}
  require(not refusal_of(require_the_fingerprints_of_the_three_runs, run_of_the_real_modules, run_of_the_shims, run_of_the_shims), "the requirement on the fingerprints refuses the right three runs")
  plant("planted fingerprints: the reference was run with the shims", refusal_of(require_the_fingerprints_of_the_three_runs, run_of_the_shims, run_of_the_shims, run_of_the_shims),
        "the reference run is not the real modules of Node")
  plant("planted fingerprints: the shims in Node are the real modules", refusal_of(require_the_fingerprints_of_the_three_runs, run_of_the_real_modules, run_of_the_real_modules, run_of_the_shims),
        "the run of the shims in Node is not the shims")
  plant("planted fingerprints: the shims in the page are the real modules", refusal_of(require_the_fingerprints_of_the_three_runs, run_of_the_real_modules, run_of_the_shims, run_of_the_real_modules),
        "the run of the shims in the page is not the shims")
  # (c) the secret of the test member in an output (check 4): each form of it, in each output; the hexadecimal forms written in upper case, which the scan must also find
  planted_secret = 123456789012345678901234567890
  forms_of_the_planted_secret = [str(planted_secret), format(planted_secret, "x"), encode_field_element_as_wire_text(planted_secret)]
  names_of_the_outputs = ["the result of the page", "the output of Chromium", "the requests that the server saw"]
  require(not refusal_of(require_that_the_secret_is_in_none_of_the_outputs, {name: "nothing of the secret" for name in names_of_the_outputs}, forms_of_the_planted_secret), "the scan for the secret refuses outputs that hold none")
  for name_of_the_output in names_of_the_outputs:
    for form in forms_of_the_planted_secret:
      outputs = {name: "nothing of the secret" for name in names_of_the_outputs}
      outputs[name_of_the_output] = "before " + form.upper() + " after"
      plant(f"planted secret in {name_of_the_output}: {form[:12]}...", refusal_of(require_that_the_secret_is_in_none_of_the_outputs, outputs, forms_of_the_planted_secret), f"the secret of the test member appears in {name_of_the_output}")
  # (d) the probes of the page that tries to reach other host names (check 2), planted in the real result of that run
  run_with_the_outside_network = run_the_page_in_one_mode("outside_network")
  result_with_the_outside_network = require_a_result_without_a_failure_of_the_page(run_with_the_outside_network)
  server_port_of_that_run = run_with_the_outside_network.server_port

  def damaged_probes(change: Callable[[dict], None]) -> List[str]:
    planted = copy.deepcopy(result_with_the_outside_network)
    change(planted)
    return refusal_of(require_the_probes_of_the_run_with_the_outside_network, planted, server_port_of_that_run)

  require(not refusal_of(require_the_probes_of_the_run_with_the_outside_network, result_with_the_outside_network, server_port_of_that_run), "the requirement on the probes refuses the real result of the run")
  plant("planted probes: the server of the gate was not reached", damaged_probes(lambda planted: planted["probe_of_the_server_of_the_gate"].update(was_reached=False)), "the request to the server of the gate itself did not work")
  plant("planted probes: the server of the gate answered 404", damaged_probes(lambda planted: planted["probe_of_the_server_of_the_gate"].update(status=404)), "the request to the server of the gate itself did not work")
  plant("planted probes: only four other host names were tried", damaged_probes(lambda planted: planted.update(probes_of_other_host_names=planted["probes_of_other_host_names"][:4])), "other host names were tried")
  plant("planted probes: the first probe does not ask for the server under the name localhost", damaged_probes(lambda planted: planted["probes_of_other_host_names"][0].update(address="http://example.com/")),
        "the first probe must ask for the server of the gate itself under the name localhost")
  plant("planted probes: another host name was reached", damaged_probes(lambda planted: planted["probes_of_other_host_names"][2].update(was_reached=True)), "the browser reached a host that is not the server of the gate")
  # (e) the facts that a run of the page shows about the browser (check 5), planted in the real results of a mode that loads the library and of a mode that does not
  version_text = get_the_chromium_program_and_its_version()[1]
  major_version = re.search(r"(\d+)\.\d+\.\d+\.\d+", version_text).group(1)
  result_of_the_mode_that_loads_the_library = require_a_result_without_a_failure_of_the_page(run_the_page_in_one_mode("vectors"))
  result_of_the_mode_that_does_not = require_a_result_without_a_failure_of_the_page(run_the_page_in_one_mode("shims"))
  require(not refusal_of(require_the_facts_that_one_run_of_the_page_shows_about_the_browser, "vectors", result_of_the_mode_that_loads_the_library, True, major_version, version_text), "the requirement on the browser facts refuses the real result of a run")
  require(not refusal_of(require_the_facts_that_one_run_of_the_page_shows_about_the_browser, "shims", result_of_the_mode_that_does_not, True, major_version, version_text), "the requirement on the browser facts refuses the real result of a run")

  def damaged_facts(mode: str, result: dict, change: Callable[[dict], None], profile_was_used: bool = True) -> List[str]:
    planted = copy.deepcopy(result)
    change(planted)
    return refusal_of(require_the_facts_that_one_run_of_the_page_shows_about_the_browser, mode, planted, profile_was_used, major_version, version_text)

  names_added_key = "names_added_to_the_global_object_since_the_page_started"
  facts_plants = [
    ("the user agent is another browser's", "vectors", result_of_the_mode_that_loads_the_library, lambda planted: planted["browser"].update(user_agent="Mozilla/5.0 Firefox/130.0"), True, "does not match the Chromium"),
    ("the page has no document and window", "vectors", result_of_the_mode_that_loads_the_library, lambda planted: planted["browser"].update(has_a_document_and_a_window=False), True, "has no document and window"),
    ("Chromium wrote nothing into the new profile folder", "vectors", result_of_the_mode_that_loads_the_library, lambda planted: None, False, "wrote nothing into the new, empty profile folder"),
    ("WebAssembly is not available", "vectors", result_of_the_mode_that_loads_the_library, lambda planted: planted["browser"].update(web_assembly_is_available=False), True, "WebAssembly or Web Workers are not available"),
    ("Web Workers are not available", "vectors", result_of_the_mode_that_loads_the_library, lambda planted: planted["browser"].update(workers_are_available=False), True, "WebAssembly or Web Workers are not available"),
    ("a name that only Node has exists in the page", "vectors", result_of_the_mode_that_loads_the_library,
     lambda planted: planted["browser"]["types_of_the_names_that_only_node_has_before_the_page_defines_anything"].update(require="function"), True, "a name that only Node has existed in the page"),
    ("the page added a third global", "vectors", result_of_the_mode_that_loads_the_library, lambda planted: planted.update({names_added_key: sorted(planted[names_added_key] + ["require"])}), True, "the global object of the page gained"),
    ("the page added a global in a mode that must add none", "shims", result_of_the_mode_that_does_not, lambda planted: planted.update({names_added_key: ["Buffer"]}), True, "the global object of the page gained"),
    ("the process object has another key", "vectors", result_of_the_mode_that_loads_the_library, lambda planted: planted.update(keys_of_the_process_object_at_the_end_of_the_run=["env", "version"]), True, "the process object of the page holds"),
    ("the environment of the process object holds a variable", "vectors", result_of_the_mode_that_loads_the_library,
     lambda planted: planted.update(keys_of_the_environment_of_the_process_object_at_the_end_of_the_run=["AIRS_ZKPR_SPECIFICATION_DIRECTORY"]), True, "the process object of the page holds"),
    ("a process object exists in a mode that must have none", "shims", result_of_the_mode_that_does_not, lambda planted: planted.update(keys_of_the_process_object_at_the_end_of_the_run=["env"]), True, "the process object of the page holds"),
    ("the page defined only one global", "vectors", result_of_the_mode_that_loads_the_library, lambda planted: planted.update(globals_defined_by_the_page=["Buffer"]), True, "not exactly"),
    ("no WebAssembly module was compiled", "vectors", result_of_the_mode_that_loads_the_library,
     lambda planted: planted["number_of_calls_of_each_webassembly_function_in_the_page"].update(compile=0), True, "no WebAssembly module was compiled")]
  for name, mode, result, change, profile_was_used, text_that_the_refusal_must_hold in facts_plants:
    plant("planted browser facts: " + name, damaged_facts(mode, result, change, profile_was_used), text_that_the_refusal_must_hold)
  # (f) a server with one planted defect (check 6): a copy of the server of the project is run through the same requirements on the answers of a server
  relative_path_of_the_server = "tools/browser/node_server_that_serves_a_list_of_files_and_records_every_request.mjs"
  require(not refusal_of(require_the_right_answers_of_a_server, None), "the requirements on the answers of a server refuse the server of the project")
  defective_servers = [
    ("a server that listens on every interface", 'server.listen(0, "127.0.0.1", () =>', 'server.listen(0, "0.0.0.0", () =>', "it must listen at 127.0.0.1 only"),
    ("a server that answers 200 for a path that is not in the list", "if (file_path === undefined) { answer(response, request, 404,", "if (file_path === undefined) { answer(response, request, 200,",
     "(not in the list) was answered 200, not 404"),
    ("a server that answers an address of 2001 characters", "const LONGEST_URL_THAT_IS_ANSWERED_IN_CHARACTERS = 2000;", "const LONGEST_URL_THAT_IS_ANSWERED_IN_CHARACTERS = 2001;",
     "an address of 2001 characters was answered 404, not 414"),
    ("a server that refuses an address of 2000 characters", "const LONGEST_URL_THAT_IS_ANSWERED_IN_CHARACTERS = 2000;", "const LONGEST_URL_THAT_IS_ANSWERED_IN_CHARACTERS = 1999;",
     "an address of 2000 characters was answered 414, not 404")]
  for position, (name, old_text, new_text, text_that_the_refusal_must_hold) in enumerate(defective_servers):
    server_copy = make_a_copy_of_a_file_with_one_text_replaced(relative_path_of_the_server, old_text, new_text, f"server_with_a_defect_{position}.mjs")
    plant("planted server: " + name, refusal_of(require_the_right_answers_of_a_server, server_copy), text_that_the_refusal_must_hold)
  return number_of_damages


def check_7_negative_controls_or_raise(evidence: Dict[str, Any]) -> None:
  document, expectations = get_the_shim_cases_and_expectations()
  expected_by_key, node_verdicts = get_the_expectations_of_the_vector_files(), get_the_verdicts_of_the_node_runner()
  reference = run_the_shim_cases_in_node("real", "outcomes_of_real_node.json")
  url_of = browser_helpers.url_path_of_a_file_of_the_project
  controls: List[Dict[str, Any]] = []

  def record_the_control(name: str, problems: List[str], text_that_a_problem_must_hold: str, print_it: bool = True) -> None:
    require(problems, f"control {name}: the checks found nothing wrong with the planted defect")
    require(any(text_that_a_problem_must_hold in problem for problem in problems), f"control {name}: the problems found do not name {text_that_a_problem_must_hold!r}: {problems[:3]}")
    controls.append({"control": name, "number_of_problems": len(problems), "first_problem": problems[0][:300]})
    if print_it:
      print(f"      control {name}: {len(problems)} problems, e.g. {problems[0][:150]}")

  # (a) a SHA-256 shim whose digest has the first octet changed
  digest_copy = make_a_copy_of_a_file_with_one_text_replaced(
    RELATIVE_PATH_OF_THE_SHIM_FOR_NODE_CRYPTO, "const digest = BufferSubsetAsAUint8ArraySubclass.from(octets);",
    "const digest = BufferSubsetAsAUint8ArraySubclass.from(octets.map((octet, position) => (position === 0 ? octet ^ 1 : octet)));", "digest_with_the_first_octet_changed.mjs")
  run = run_the_page_in_one_mode("shims", "sha2_defect", {url_of(PROJECT_ROOT / RELATIVE_PATH_OF_THE_SHIM_FOR_NODE_CRYPTO): digest_copy})
  record_the_control("a SHA-2 digest with one octet changed", find_the_problems_in_the_shim_outcomes(
    document, expectations, reference, require_a_result_without_a_failure_of_the_page(run)["shim_outcomes"], True, "the shims in Chromium"), "digests differ from hashlib")
  # (b) an Ed25519 shim that accepts every signature
  ed25519_copy = make_a_copy_of_a_file_with_one_text_replaced(RELATIVE_PATH_OF_THE_SHIM_FOR_ED25519, "  return difference === 0;\n}", "  return true;\n}", "ed25519_that_accepts_everything.mjs")
  replacement_for_ed25519 = {url_of(PROJECT_ROOT / RELATIVE_PATH_OF_THE_SHIM_FOR_ED25519): ed25519_copy}
  run = run_the_page_in_one_mode("shims", "ed25519_defect", replacement_for_ed25519)
  record_the_control("an Ed25519 shim that accepts everything, the shim cases", find_the_problems_in_the_shim_outcomes(
    document, expectations, reference, require_a_result_without_a_failure_of_the_page(run)["shim_outcomes"], True, "the shims in Chromium"), "verdicts differ from OpenSSL")
  run = run_the_page_in_one_mode("proof", "ed25519_defect", replacement_for_ed25519)
  record_the_control("an Ed25519 shim that accepts everything, the planted signed roots", find_the_problems_in_the_outcomes_for_the_planted_signed_roots(
    require_a_result_without_a_failure_of_the_page(run).get("outcomes_of_trusting_the_planted_signed_roots"), get_the_world_and_the_inputs_of_the_proof()["planted_signed_roots"], "the page"), "the library trusted it")
  # (c) a library module with a syntax error
  broken_copy = make_a_copy_of_a_file_with_one_text_replaced(
    "javascript/src/core/specification_files_locator.mjs", 'export const ENVIRONMENT_VARIABLE_THAT_OVERRIDES_THE_SPECIFICATION_DIRECTORY = "AIRS_ZKPR_SPECIFICATION_DIRECTORY";',
    'export const ENVIRONMENT_VARIABLE_THAT_OVERRIDES_THE_SPECIFICATION_DIRECTORY = ;', "locator_with_a_syntax_error.mjs")
  run = run_the_page_in_one_mode("vectors", "syntax_error", {url_of(PROJECT_ROOT / "javascript/src/core/specification_files_locator.mjs"): broken_copy})
  record_the_control("a library module with a syntax error", find_the_problems_in_the_verdicts_of_a_vector_run(run.result, "the page", expected_by_key, node_verdicts), "the page failed")
  # (d) one expectation of one case changed in a vector file: the page's verdict is right, the file is not, and the gate names the case
  name_of_the_changed_case = "expected challenge is another valid value"
  changed_vector_file, recipe_directory = make_a_copy_of_a_vector_file_with_one_expectation_changed(
    "r1-scoped-nickname-presentation.json", name_of_the_changed_case, "reason_for_rejection", "scope_mismatch", "r1_vectors_with_one_expectation_changed.json")
  run = run_the_page_in_one_mode("vectors", "one_expectation_changed", {"/vectors/r1-scoped-nickname-presentation.json": changed_vector_file})
  problems = find_the_problems_in_the_verdicts_of_a_vector_run(run.result, "the page", expected_by_key, node_verdicts)
  require(problems and all(name_of_the_changed_case in problem for problem in problems), f"the problems of the changed expectation must all name the case {name_of_the_changed_case!r}: {problems[:3]}")
  record_the_control("one expectation changed in a vector file (named by case)", problems, name_of_the_changed_case)
  # (e) an entry module that imports a path that is not in the list: the library does not load, and for another reason than the missing globals
  entry_copy = make_a_copy_of_a_file_with_one_text_replaced(
    "javascript/src/index.mjs", "// airs-zero-knowledge-privacy-recipes: reference implementations",
    'import "./core/this_module_is_not_in_the_list_of_the_server.mjs";\n// airs-zero-knowledge-privacy-recipes: reference implementations', "index_that_imports_an_unlisted_module.mjs")
  run = run_the_page_in_one_mode("without_globals", "unlisted_import", {url_of(PROJECT_ROOT / "javascript/src/index.mjs"): entry_copy})
  problems_of_the_requests = find_the_problems_in_the_requests_of_a_run(run, sorted(set(get_the_files_that_the_page_may_load())))
  problem_text_of_the_page = ((run.result or {}).get("problem_when_loading_without_the_globals") or {})
  problems = list(problems_of_the_requests)
  if problem_text_of_the_page.get("name") != NAME_OF_THE_ERROR_THAT_THE_LIBRARY_GIVES_WITHOUT_THE_GLOBALS:
    problems.append(f"without the globals the page's error is {problem_text_of_the_page.get('name')!r}, not {NAME_OF_THE_ERROR_THAT_THE_LIBRARY_GIVES_WITHOUT_THE_GLOBALS}")
  record_the_control("an entry module that imports an unlisted path", problems, "not answered 200")
  # (f) planted damage fed straight to the comparison functions of the gate (no browser): each kind of damage that a comparison exists to find is planted in the outcomes, requests or results that it reads,
  # and the comparison must find it, each for its own reason. A comparison that has become weaker than the one that found the defects above would pass those controls and fail these.
  record_the_planted_control = lambda name, problems, text: record_the_control(name, problems, text, False)  # noqa: E731
  number_of_damages_planted_in_memory = run_the_planted_damage_through_the_comparison_of_the_shim_outcomes(
    document, expectations, reference, run_the_shim_cases_in_node("shims", "outcomes_of_the_shims_in_node.json"), record_the_planted_control)
  number_of_damages_planted_in_memory += run_the_planted_damage_through_the_comparison_of_the_requests(record_the_planted_control)
  number_of_damages_planted_in_memory += run_the_planted_damage_through_the_comparison_of_the_vector_verdicts(
    require_a_result_without_a_failure_of_the_page(run_the_page_in_one_mode("vectors")), expected_by_key, node_verdicts, record_the_planted_control)
  number_of_damages_planted_in_memory += run_the_planted_damage_through_the_comparison_of_the_planted_signed_roots(get_the_world_and_the_inputs_of_the_proof()["planted_signed_roots"], record_the_planted_control)
  number_of_damages_planted_in_memory += run_the_planted_damage_through_the_requirements_on_numbers_fingerprints_secrets_probes_browser_facts_and_the_server(record_the_planted_control)
  evidence["negative_controls"] = controls
  evidence["number_of_damages_planted_in_memory_and_found_by_the_comparison_functions"] = number_of_damages_planted_in_memory
  print(f"      {number_of_damages_planted_in_memory} more damages planted in the outcomes, requests and results that the comparison functions read, each found for its own reason")
  print(f"      {len(controls)} planted defects in all, each found by the check that should find it")


# ================================================================================================================================================ check 8

def find_the_processes_whose_command_line_holds(text: str) -> List[int]:
  """The numbers of the processes (not zombies) with `text` in their command line, read from /proc: the gate's own, independent view of the leftovers of a killed helper."""
  return browser_helpers.list_the_processes_that_are_alive_in_the_sessions_or_hold_the_text([], text)


def read_the_state_letter_of_a_process_from_proc_or_none(process_number: int) -> Optional[str]:
  """The gate's own reading of /proc/<number>/stat (the helper has its own): the state letter after the command name, which is cut at its last bracket; None if there is no such process."""
  try:
    text = Path(f"/proc/{process_number}/stat").read_text(encoding="utf-8", errors="replace")
  except OSError:
    return None
  return text[text.rindex(")") + 2]


def prove_that_the_scanner_for_leftovers_sees_a_planted_process_folder_and_port(scan: Optional[Callable[[], Dict[str, List]]] = None) -> Dict[str, Any]:
  """A scanner that cannot see anything would find nothing left behind at the end of every run. So a process, a folder and a port are planted, the scanner must name each, and after they are removed it must name none.
  A process that has ended and only waits to be counted by its parent (a zombie, which holds nothing and which the gate cannot end) is planted too, and the scanner must NOT name it.
  `scan` is the scanner that is tried (the scanner of the helper when it is None); the negative controls of check 8 give it a scanner with a defect, and this proof must then refuse."""
  scanner = browser_helpers.find_what_is_left_behind_by_the_browser_test if scan is None else scan
  prefix = browser_helpers.PREFIX_OF_THE_NAMES_OF_THE_TEMPORARY_FOLDERS
  planted_folder = Path(tempfile.gettempdir()) / (prefix + "planted_folder_for_the_scanner")
  planted_folder.mkdir()
  sleeping_program = "import time; time.sleep(300)"
  process_found_by_its_session = subprocess.Popen([sys.executable, "-c", sleeping_program], start_new_session=True)
  process_found_by_the_text_in_its_command_line = subprocess.Popen([sys.executable, "-c", sleeping_program, prefix + "planted_process_for_the_scanner"])
  process_that_must_not_be_found = subprocess.Popen([sys.executable, "-c", sleeping_program, "a_text_that_the_scanner_does_not_look_for"])
  process_that_ended_and_only_waits_to_be_counted = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)
  listening_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  listening_socket.bind(("127.0.0.1", 0))
  listening_socket.listen(1)
  planted_port = listening_socket.getsockname()[1]
  browser_helpers.SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE.append(process_found_by_its_session.pid)
  browser_helpers.SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE.append(process_that_ended_and_only_waits_to_be_counted.pid)
  browser_helpers.PORTS_OF_THE_SERVERS_STARTED_BY_THIS_MODULE.append(planted_port)
  try:
    # (the parent has not asked for the end of this process, so once it has ended it stays a zombie until the `wait` in the cleanup below)
    deadline_for_the_planted_process_to_end = time.monotonic() + 30
    while read_the_state_letter_of_a_process_from_proc_or_none(process_that_ended_and_only_waits_to_be_counted.pid) != "Z" and time.monotonic() < deadline_for_the_planted_process_to_end:
      time.sleep(0.05)
    require(read_the_state_letter_of_a_process_from_proc_or_none(process_that_ended_and_only_waits_to_be_counted.pid) == "Z", "the planted process that ended did not become a zombie within 30 seconds")
    with_the_plants = scanner()
    require(process_found_by_its_session.pid in with_the_plants["processes_still_alive"], "the scanner for leftovers did not name a planted process of a session that the gate started")
    require(process_found_by_the_text_in_its_command_line.pid in with_the_plants["processes_still_alive"], "the scanner for leftovers did not name a planted process that has the prefix of the gate's folders in its command line")
    require(process_that_must_not_be_found.pid not in with_the_plants["processes_still_alive"], "the scanner for leftovers named a process that has nothing to do with the gate")
    require(process_that_ended_and_only_waits_to_be_counted.pid not in with_the_plants["processes_still_alive"],
            "the scanner for leftovers named a process that has ended and only waits to be counted by its parent (a zombie)")
    require(str(planted_folder) in with_the_plants["temporary_folders_still_there"], "the scanner for leftovers did not name a planted temporary folder")
    require(planted_port in with_the_plants["ports_that_still_accept_connections"], "the scanner for leftovers did not name a planted port that accepts connections")
  finally:
    for process in (process_found_by_its_session, process_found_by_the_text_in_its_command_line, process_that_must_not_be_found, process_that_ended_and_only_waits_to_be_counted):
      process.kill()
      process.wait()
    listening_socket.close()
    planted_folder.rmdir()
    browser_helpers.SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE.remove(process_found_by_its_session.pid)
    browser_helpers.SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE.remove(process_that_ended_and_only_waits_to_be_counted.pid)
    browser_helpers.PORTS_OF_THE_SERVERS_STARTED_BY_THIS_MODULE.remove(planted_port)
  after_the_removal = scanner()
  # (the scratch folder of the gate itself is still there at this point; it is removed at the end of check 8)
  require(after_the_removal == {"processes_still_alive": [], "temporary_folders_still_there": [str(get_the_scratch_folder())], "ports_that_still_accept_connections": []},
          f"after the planted process, folder and port were removed the scanner still names: {after_the_removal}")
  return {"named_with_the_plants": {name: len(items) for name, items in with_the_plants.items()}, "named_after_their_removal": 0, "a_zombie_was_planted_and_not_named": True}


@contextlib.contextmanager
def a_function_of_the_helper_that_is_replaced_for_a_while(name_of_the_function: str, replacement: Callable[..., Any]) -> Iterator[None]:
  """For the negative controls of the scanner: the scanner of the helper calls its own functions by their names in the module, so a function of the module that is replaced for a while gives a scanner with a defect."""
  original = getattr(browser_helpers, name_of_the_function)
  setattr(browser_helpers, name_of_the_function, replacement)
  try:
    yield
  finally:
    setattr(browser_helpers, name_of_the_function, original)


def prove_that_the_proof_of_the_scanner_refuses_a_scanner_that_is_blind_in_one_way() -> Dict[str, Any]:
  """Each defect that a scanner for leftovers could have is given to the proof above, which must refuse it for the reason that belongs to that defect: a scanner that sees no process, one that sees only the
  sessions, one that sees only the command lines, one that names every process, one that counts a zombie, one that sees no folder, one that sees no port, and one that always names a folder."""
  original_list_function = browser_helpers.list_the_processes_that_are_alive_in_the_sessions_or_hold_the_text
  original_state_reader = browser_helpers.read_the_session_number_and_state_of_a_process
  real_scan = browser_helpers.find_what_is_left_behind_by_the_browser_test

  def names_every_process_except_the_gate(session_numbers: Iterable[int], text_in_the_command_line: str) -> List[int]:
    return sorted(int(entry.name) for entry in Path("/proc").iterdir() if entry.name.isdigit() and int(entry.name) != os.getpid())

  def cannot_tell_a_zombie_from_a_sleeping_process(process_number: int) -> Optional[Tuple[int, str]]:
    session_and_state = original_state_reader(process_number)
    return None if session_and_state is None else (session_and_state[0], "S" if session_and_state[1] == "Z" else session_and_state[1])

  controls = [
    ("a scanner that sees no process", "list_the_processes_that_are_alive_in_the_sessions_or_hold_the_text", lambda session_numbers, text_in_the_command_line: [], None,
     "did not name a planted process of a session"),
    ("a scanner that sees only the sessions", "list_the_processes_that_are_alive_in_the_sessions_or_hold_the_text",
     lambda session_numbers, text_in_the_command_line: original_list_function(session_numbers, "\0no process has this text in its command line\0"), None, "did not name a planted process that has the prefix"),
    ("a scanner that sees only the command lines", "list_the_processes_that_are_alive_in_the_sessions_or_hold_the_text",
     lambda session_numbers, text_in_the_command_line: original_list_function([], text_in_the_command_line), None, "did not name a planted process of a session"),
    ("a scanner that names every process", "list_the_processes_that_are_alive_in_the_sessions_or_hold_the_text", names_every_process_except_the_gate, None, "named a process that has nothing to do with the gate"),
    ("a scanner that counts a zombie", "read_the_session_number_and_state_of_a_process", cannot_tell_a_zombie_from_a_sleeping_process, None, "a zombie"),
    ("a scanner that sees no folder", None, None, lambda: {**real_scan(), "temporary_folders_still_there": []}, "did not name a planted temporary folder"),
    ("a scanner that sees no port", None, None, lambda: {**real_scan(), "ports_that_still_accept_connections": []}, "did not name a planted port"),
    ("a scanner that always names a folder", None, None,
     lambda: {**real_scan(), "temporary_folders_still_there": sorted(real_scan()["temporary_folders_still_there"] + ["/tmp/a_folder_that_the_scanner_always_names"])}, "the scanner still names")]
  names_of_the_controls: List[str] = []
  for name, name_of_the_function_to_replace, replacement, scan_with_a_defect, text_that_the_refusal_must_hold in controls:
    if name_of_the_function_to_replace is not None:
      with a_function_of_the_helper_that_is_replaced_for_a_while(name_of_the_function_to_replace, replacement):
        refusal = collect_the_refusal_of_a_check_that_judges_with_require(prove_that_the_scanner_for_leftovers_sees_a_planted_process_folder_and_port, None)
    else:
      refusal = collect_the_refusal_of_a_check_that_judges_with_require(prove_that_the_scanner_for_leftovers_sees_a_planted_process_folder_and_port, scan_with_a_defect)
    require(refusal, f"control {name}: the proof of the scanner found nothing wrong with the planted defect")
    require(text_that_the_refusal_must_hold in refusal[0], f"control {name}: the proof of the scanner refused, but not for the reason of the defect ({text_that_the_refusal_must_hold!r}): {refusal[0][:300]}")
    names_of_the_controls.append(name)
  # a scanner without a defect is accepted again after all the replacements were undone
  prove_that_the_scanner_for_leftovers_sees_a_planted_process_folder_and_port(None)
  return {"scanners_with_a_defect_that_the_proof_refused": names_of_the_controls}


SOURCE_OF_A_PLANTED_HELPER_WHOSE_TWO_CHILDREN_DO_NOT_DIE_WITH_IT = (
  "import os, subprocess, sys, time\n"
  "prefix = f'airs_zkpr_browser_test_{os.getpid()}_'\n"
  "for text_of_the_command_line in ('node_server_that_serves_a_list_of_files', '--user-data-dir='):\n"
  "  subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(300)', prefix + 'planted_child ' + text_of_the_command_line], start_new_session=True)\n"
  "time.sleep(300)\n")
SECONDS_THAT_A_KILLED_HELPER_MAY_TAKE_TO_LEAVE_NOTHING_BEHIND = 15
SECONDS_THAT_THE_PLANTED_HELPER_IS_GIVEN_TO_LEAVE_NOTHING_BEHIND = 3


def prove_that_a_killed_helper_leaves_no_server_and_no_browser_behind(folder: Path, planted_helper_whose_children_do_not_die_with_it: bool = False) -> Dict[str, Any]:
  """The gate starts a helper that serves a page that never answers and starts Chromium on it, kills the helper with SIGKILL (the way a hung run of the mutation meta-test is ended), and requires that the
  server and the browser, its children, are gone within seconds (PR_SET_PDEATHSIG, set between fork and exec). The gate removes the folders that the helper could not remove itself, and ends the processes
  that it left. With `planted_helper_whose_children_do_not_die_with_it` the helper is a planted one whose two children (named like a server and a browser) are not told to die with it: the proof must then refuse."""
  if planted_helper_whose_children_do_not_die_with_it:
    helper_source, arguments_of_the_helper, seconds_to_wait_after_the_kill = SOURCE_OF_A_PLANTED_HELPER_WHOSE_TWO_CHILDREN_DO_NOT_DIE_WITH_IT, [], SECONDS_THAT_THE_PLANTED_HELPER_IS_GIVEN_TO_LEAVE_NOTHING_BEHIND
  else:
    hanging_runner = folder / "runner_that_never_answers_for_the_killed_helper.mjs"
    hanging_runner.write_text("await new Promise(() => {});\n", encoding="utf-8")
    served = dict(get_the_files_that_the_page_may_load())
    served.update(write_the_input_files_of_a_run_and_return_them_by_url_path("shims"))
    served[browser_helpers.url_path_of_a_file_of_the_project(PROJECT_ROOT / RELATIVE_PATH_OF_THE_PAGE_RUNNER)] = hanging_runner
    list_file = folder / "files_for_the_killed_helper.json"
    browser_helpers.write_a_json_file(list_file, {url_path: str(file) for url_path, file in served.items()})
    helper_source = (
      "import json, sys\n"
      f"sys.path.insert(0, {str(PROJECT_ROOT / 'tools')!r})\n"
      "import phase8_browser_test_gate_helpers as helpers\n"
      "from pathlib import Path\n"
      "files = {url_path: Path(file) for url_path, file in json.load(open(sys.argv[1])).items()}\n"
      "helpers.run_the_page_in_headless_chromium('shims', files, 600, sys.argv[2])\n")
    arguments_of_the_helper, seconds_to_wait_after_the_kill = [str(list_file), get_the_chromium_program_and_its_version()[0]], SECONDS_THAT_A_KILLED_HELPER_MAY_TAKE_TO_LEAVE_NOTHING_BEHIND
  helper = subprocess.Popen([sys.executable, "-c", helper_source, *arguments_of_the_helper], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
  prefix_of_the_helper = f"airs_zkpr_browser_test_{helper.pid}_"
  try:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
      holders = find_the_processes_whose_command_line_holds(prefix_of_the_helper)
      command_lines = []
      for number in holders:
        try:
          command_lines.append((Path("/proc") / str(number) / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace"))
        except OSError:
          pass
      if any("node_server_that_serves_a_list_of_files" in line for line in command_lines) and any("--user-data-dir=" in line for line in command_lines) and helper.poll() is None:
        break
      time.sleep(0.3)
    else:
      raise AssertionError("the helper did not start a server and a browser within 60 seconds")
    number_of_processes_before_the_kill = len(find_the_processes_whose_command_line_holds(prefix_of_the_helper))
  finally:
    helper.kill()
    helper.wait()
  deadline = time.monotonic() + seconds_to_wait_after_the_kill
  left_after_the_kill = find_the_processes_whose_command_line_holds(prefix_of_the_helper)
  while left_after_the_kill and time.monotonic() < deadline:
    time.sleep(0.3)
    left_after_the_kill = find_the_processes_whose_command_line_holds(prefix_of_the_helper)
  for number_of_a_process_left_by_the_helper in left_after_the_kill:
    try:
      os.kill(number_of_a_process_left_by_the_helper, signal.SIGKILL)
    except ProcessLookupError:
      pass
  for folder_left_by_the_helper in Path(tempfile.gettempdir()).glob(prefix_of_the_helper + "*"):
    shutil.rmtree(folder_left_by_the_helper, ignore_errors=True)
  require(not left_after_the_kill, f"{len(left_after_the_kill)} processes of a helper that was killed are still alive {seconds_to_wait_after_the_kill} seconds later: {left_after_the_kill[:6]}")
  return {"number_of_processes_of_the_helper_before_the_kill": number_of_processes_before_the_kill, "number_of_processes_of_the_helper_15_seconds_after_the_kill": 0}


def read_the_command_line_of_a_process_or_empty_text(process_number: int) -> str:
  try:
    return (Path("/proc") / str(process_number) / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
  except OSError:
    return ""


def require_that_the_helper_noted_what_it_started(number_of_sessions_before: int, number_of_ports_before: int, number_of_new_sessions_that_it_must_have_noted: int, texts_in_the_command_lines_of_the_new_sessions: List[str],
                                                  port_of_the_server: int) -> None:
  """The helper writes down the session of each process that it starts and the port of each server, and the scanner for leftovers looks at exactly those lists, so a process or a port that the helper does not
  write down could never be found as a leftover. After a server (and a browser) were started the lists must be longer by the right number, the newest sessions must be the processes that the text names, and the
  last port must be the port of the server."""
  sessions = browser_helpers.SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE
  require(len(sessions) == number_of_sessions_before + number_of_new_sessions_that_it_must_have_noted,
          f"the helper noted {len(sessions) - number_of_sessions_before} new sessions for what it started, not {number_of_new_sessions_that_it_must_have_noted}")
  for session_number, text_that_its_command_line_must_hold in zip(sessions[number_of_sessions_before:], texts_in_the_command_lines_of_the_new_sessions):
    command_line = read_the_command_line_of_a_process_or_empty_text(session_number)
    require(text_that_its_command_line_must_hold in command_line, f"the session {session_number} that the helper noted is not the process of {text_that_its_command_line_must_hold!r}: {command_line[:120]!r}")
  ports = browser_helpers.PORTS_OF_THE_SERVERS_STARTED_BY_THIS_MODULE
  require(len(ports) == number_of_ports_before + 1 and ports[-1] == port_of_the_server, f"the helper noted the ports {ports[number_of_ports_before:]} for a server at {port_of_the_server}")


def check_8_no_leftovers_or_raise(evidence: Dict[str, Any]) -> None:
  folder = get_the_scratch_folder()
  # (0) the scanner for leftovers sees what it should see (a scanner that sees nothing would make every later line of this check pass)
  evidence_of_the_scanner = prove_that_the_scanner_for_leftovers_sees_a_planted_process_folder_and_port()
  # (1) a page that never answers (a runner module that waits for ever) is ended at the time limit, with its server and its browser
  hanging_runner = folder / "runner_that_never_answers.mjs"
  hanging_runner.write_text("await new Promise(() => {});\n", encoding="utf-8")
  number_of_sessions_before_the_hanging_page = len(browser_helpers.SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE)
  number_of_ports_before_the_hanging_page = len(browser_helpers.PORTS_OF_THE_SERVERS_STARTED_BY_THIS_MODULE)
  started_at = time.monotonic()
  run = run_the_page_in_one_mode("shims", "page_that_never_answers", {browser_helpers.url_path_of_a_file_of_the_project(PROJECT_ROOT / RELATIVE_PATH_OF_THE_PAGE_RUNNER): hanging_runner},
                                 SECONDS_A_PLANTED_HANGING_PAGE_MAY_TAKE)
  seconds_it_took = time.monotonic() - started_at
  require(run.timed_out and run.result is None, "a page that never answers was not reported as timed out")
  require(seconds_it_took < SECONDS_A_PLANTED_HANGING_PAGE_MAY_TAKE + 30, f"the page that never answers was ended after {seconds_it_took:.0f} s, its limit was {SECONDS_A_PLANTED_HANGING_PAGE_MAY_TAKE} s")
  left = browser_helpers.find_what_is_left_behind_by_the_browser_test()
  require(not left["processes_still_alive"] and not left["ports_that_still_accept_connections"], f"after the page that never answers: {left}")
  # (the processes are gone now, so only the lengths of the lists can be compared here: the helper must have written down two sessions, the server's and the browser's, and the port of the server;
  # step (2) compares the command line of a session while its process is still alive)
  require(len(browser_helpers.SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE) == number_of_sessions_before_the_hanging_page + 2,
          f"the helper noted {len(browser_helpers.SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE) - number_of_sessions_before_the_hanging_page} new sessions for a server and a browser, not 2")
  require(len(browser_helpers.PORTS_OF_THE_SERVERS_STARTED_BY_THIS_MODULE) == number_of_ports_before_the_hanging_page + 1 and browser_helpers.PORTS_OF_THE_SERVERS_STARTED_BY_THIS_MODULE[-1] == run.server_port,
          f"the helper noted the ports {browser_helpers.PORTS_OF_THE_SERVERS_STARTED_BY_THIS_MODULE[number_of_ports_before_the_hanging_page:]} for a server at {run.server_port}")
  # (2) an exception inside the context of the server ends the server
  port_of_the_server_with_an_exception = 0
  number_of_sessions_before_the_server_with_an_exception = len(browser_helpers.SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE)
  number_of_ports_before_the_server_with_an_exception = len(browser_helpers.PORTS_OF_THE_SERVERS_STARTED_BY_THIS_MODULE)
  try:
    with browser_helpers.ServerThatServesAListOfFilesAndRecordsEveryRequest({"/listed.json": PROJECT_ROOT / "spec" / "error_codes.json"}) as server:
      port_of_the_server_with_an_exception = server.port
      require(read_the_listening_address_of_a_port(server.port) == "127.0.0.1", "the planted server does not listen")
      require_that_the_helper_noted_what_it_started(number_of_sessions_before_the_server_with_an_exception, number_of_ports_before_the_server_with_an_exception, 1, ["node_server_that_serves_a_list_of_files"], server.port)
      raise RuntimeError("planted exception inside the context of the server")
  except RuntimeError:
    pass
  require(port_of_the_server_with_an_exception and not browser_helpers.a_port_accepts_connections(port_of_the_server_with_an_exception) and read_the_listening_address_of_a_port(port_of_the_server_with_an_exception) is None,
          "the server was still listening after an exception in its context")
  # (3) a server that is left alone ends itself
  with browser_helpers.ServerThatServesAListOfFilesAndRecordsEveryRequest({"/listed.json": PROJECT_ROOT / "spec" / "error_codes.json"}, SECONDS_A_PLANTED_SERVER_LIVES) as server:
    deadline = time.monotonic() + SECONDS_A_PLANTED_SERVER_LIVES + 20
    while server.read_the_exit_status_or_none() is None and time.monotonic() < deadline:
      time.sleep(0.2)
    require(server.read_the_exit_status_or_none() == 3, f"a server with {SECONDS_A_PLANTED_SERVER_LIVES} seconds to live did not end itself with status 3 (status {server.read_the_exit_status_or_none()})")
  # (4) a helper that is killed leaves no server and no browser behind
  evidence_of_the_killed_helper = prove_that_a_killed_helper_leaves_no_server_and_no_browser_behind(folder)
  # (4b) the two proofs above are themselves tried on defects: a scanner that is blind in one way each time, and a helper whose children do not die with it, must all be refused
  evidence_of_the_scanners_with_a_defect = prove_that_the_proof_of_the_scanner_refuses_a_scanner_that_is_blind_in_one_way()
  refusal_of_a_helper_that_leaves_its_children = collect_the_refusal_of_a_check_that_judges_with_require(prove_that_a_killed_helper_leaves_no_server_and_no_browser_behind, folder, True)
  require(refusal_of_a_helper_that_leaves_its_children, "control a helper whose children do not die with it: the proof of the killed helper found nothing wrong")
  require("processes of a helper that was killed are still alive" in refusal_of_a_helper_that_leaves_its_children[0],
          f"control a helper whose children do not die with it: the proof refused, but not because processes were left: {refusal_of_a_helper_that_leaves_its_children[0][:300]}")
  # (5) at the end: the machine holds nothing of the gate except its own scratch folder, which is removed now
  remove_the_scratch_folder_of_the_gate()
  left = browser_helpers.find_what_is_left_behind_by_the_browser_test()
  require(left == {"processes_still_alive": [], "temporary_folders_still_there": [], "ports_that_still_accept_connections": []}, f"the gate leaves things behind: {left}")
  evidence["no_leftovers"] = {
    "the_scanner_for_leftovers_named_a_planted_process_folder_and_port": evidence_of_the_scanner, "a_helper_that_was_killed": evidence_of_the_killed_helper,
    "scanners_with_a_defect_that_the_proof_of_the_scanner_refused": evidence_of_the_scanners_with_a_defect["scanners_with_a_defect_that_the_proof_refused"],
    "a_planted_helper_whose_children_do_not_die_with_it_was_refused": refusal_of_a_helper_that_leaves_its_children[0][:200],
    "seconds_the_page_that_never_answers_took_with_a_limit_of_4": round(seconds_it_took, 1), "number_of_sessions_started_by_the_gate": len(browser_helpers.SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE),
    "number_of_ports_opened_by_the_gate": len(browser_helpers.PORTS_OF_THE_SERVERS_STARTED_BY_THIS_MODULE), "number_of_temporary_folders_made_by_the_gate": len(browser_helpers.TEMPORARY_FOLDERS_MADE_BY_THIS_MODULE),
    "left_behind_at_the_end": left}
  print(f"      the scanner names a planted process, folder and port and leaves a zombie alone; a helper that is killed leaves {evidence_of_the_killed_helper['number_of_processes_of_the_helper_15_seconds_after_the_kill']} of its "
        f"{evidence_of_the_killed_helper['number_of_processes_of_the_helper_before_the_kill']} processes")
  print(f"      the proof of the scanner refused {len(evidence_of_the_scanners_with_a_defect['scanners_with_a_defect_that_the_proof_refused'])} scanners that are each blind in one way, and the proof of the killed helper refused a planted helper whose children do not die with it")
  print(f"      a page that never answers ended after {seconds_it_took:.1f} s; an exception and the end of its time end a server; at the end {len(browser_helpers.SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE)} "
        f"sessions, {len(browser_helpers.PORTS_OF_THE_SERVERS_STARTED_BY_THIS_MODULE)} ports and {len(browser_helpers.TEMPORARY_FOLDERS_MADE_BY_THIS_MODULE)} folders are all gone")


# ================================================================================================================================================ the list of the checks

def make_a_numbered_check(number: int, label: str, check_function: Callable[[Dict[str, Any]], None]) -> Callable[[Dict[str, Any]], None]:
  def run_one_check(evidence: Dict[str, Any]) -> None:
    print(f"[{number}/8] {label} ...")
    check_function(evidence)
    print("      PASS")
  run_one_check.__name__ = "run_check_" + str(number)
  return run_one_check


NUMBER_OF_CHECKS = 8
CHECKS = [
  ("the shims alone", make_a_numbered_check(1, "the shims alone: the real modules of Node, the shims in Node and in Chromium, hashlib, OpenSSL and RFC 8032", check_1_the_shims_alone_or_raise)),
  ("the page and the server", make_a_numbered_check(2, "the page and the server: one result per run, only listed paths, only the origin of the server, no other host name", check_2_the_page_and_the_server_or_raise)),
  ("the verdicts", make_a_numbered_check(3, "the verdicts of the presentation cases in Chromium equal the vector files and the Node runner", check_3_the_verdicts_of_the_presentation_cases_or_raise)),
  ("a proof made in the browser", make_a_numbered_check(4, "a proof made in the browser is accepted by Python and by Node", check_4_a_proof_made_in_the_browser_or_raise)),
  ("the browser is real", make_a_numbered_check(5, "the browser is real: its version, no Node names, WebAssembly, the library needs the two globals", check_5_the_browser_is_real_or_raise)),
  ("the server", make_a_numbered_check(6, "the server serves a list and nothing else, on 127.0.0.1 only", check_6_the_server_or_raise)),
  ("negative controls", make_a_numbered_check(7, "planted defects in the shims, the library, a vector file and the list are found", check_7_negative_controls_or_raise)),
  ("no leftovers", make_a_numbered_check(8, "no process, folder or port is left behind, also after a page that never answers", check_8_no_leftovers_or_raise))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def main() -> None:
  started_at = time.monotonic()
  print("=== Phase 8 gate C8.4: THE JAVASCRIPT LIBRARY RUNS IN A REAL BROWSER ===")
  evidence: Dict[str, Any] = {"written_by_gate": Path(__file__).name}
  try:
    for _description, check in CHECKS:
      check(evidence)
  finally:
    remove_the_scratch_folder_of_the_gate()
  evidence["gate_seconds"] = round(time.monotonic() - started_at, 1)
  toolchain.write_evidence_json("phase_c8_4_browser_test", evidence)
  print()
  print(f"=== ALL PHASE 8 BROWSER TEST (C8.4) CHECKS PASS === ({evidence['gate_seconds']} s)")


if __name__ == "__main__":
  main()
