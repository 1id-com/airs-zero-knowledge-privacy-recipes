"""Phase 8 gate C8.6 THE PARAMETERS AND THEIR PROVENANCE, AS A CONTRACT VIEW (contract row RC-10; DECISIONS F34, F46, F55, F61). Fast: no proof is made and no real key is downloaded.

RUN PRECONDITIONS: the project virtualenv; parameters/<directory>/ for the eight circuits (the PROVENANCE.md, the parameter_files_record.json and the verification_key.json of each; the proving files
that a checkout does not carry may be absent); tools/fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py; in the master tree also release/release_manifest.json, which the pages' maker
(tools/build_circuit_parameters.py) needs. A release checkout has no manifest, so the maker cannot run there: the gate says in its evidence which situation it ran in and what it could not check there.

Components under test: the records, the pages and the files of parameters/; the release manifest's list of the files that are left out; the fetch tool, which is driven ONLY through its command line
(a child process, as a user runs it) against a server of this gate on 127.0.0.1. The existing gates C2.10, C4.0, C5.0 and C6.3 hold the checks of the setups themselves; this one adds what the
contract asks for the whole repository.

Independent oracles (none of them is read from the text under test): (a) the eight directory names are typed below from DECISIONS F55 and the gate text of PHASE_GATES.md; (b) every hash is made with
hashlib in this file, not with the tool's own function; (c) the rule that decides which proving files the repository carries (a proving file of 10 MiB or more is left out, a smaller one is carried)
is typed below and is compared with the manifest, with the records' sizes and with the pages; (d) the vendored upstream circuits that a circuit includes are found by a second scan, which resolves
the include lines as paths (the page maker matches their text); (e) the asset server is written here and answers each case in the way that the case needs (wrong bytes, too few, too many, 404, a
redirect, a dropped connection); (f) the files of the synthetic world of check 4 are made by this gate from a counter and SHA-256, and every installed file is compared with them byte for byte.

Checks (all GATED, in this order):
  1. THE EIGHT DIRECTORIES (RC-10): exactly the eight directories that the build list names (R1, R2, R4, R5, R8 with 16 and with 64 marks, Level B RSA-2048 and P-256), each with PROVENANCE.md,
     parameter_files_record.json and verification_key.json; the record's format, directory, circuit, the three hashes it names and the two sizes; its main source exists; its setup is called
     DEVELOPMENT ONLY, NOT A CEREMONY; the verification key is a Groth16 key on bn128 whose public signals are the record's public inputs and outputs; tools/verify_circuit_parameters.py exists.
  2. THE RECORDS EQUAL THE FILES: every file that is present has the size and the SHA-256 that its record gives; a file that is absent is a proving file (never a verification key, a record or a page);
     the gate lists each absent file with the command that fetches it; no half-downloaded `.part` file is anywhere.
  3. THE RULE THAT DECIDES WHAT A CHECKOUT CARRIES: a proving file under 10 MiB is carried by every checkout (present here) and by the release manifest; one of 10 MiB or more is left out of the repository
     by the manifest (it is fetched); the manifest leaves nothing else out of parameters/ except powers-of-tau files and junk; the verification keys, records and pages are always carried.
  4. THE FETCH TOOL, THROUGH ITS COMMAND LINE, AGAINST A SERVER OF THIS GATE: --check without network; a fetch that installs every file and sends no credential; a second run that downloads nothing;
     a download with one wrong byte, too few bytes, too many bytes, a 404, a dropped connection (each leaves no half file and installs nothing); a redirect that is followed; a present file with a
     wrong size or a wrong content (refused, left as it is, never overwritten); --only; the base URLs that are refused (http, http to another host, a password in the URL, which is not echoed);
     records that are unusable (a path as a name, a bad hash, no size, two records that disagree); a stale `.part` file; --prepare-assets-directory with its refusals.
  5. THE PAGES: every PROVENANCE.md says that the setup is DEVELOPMENT ONLY, NOT A CEREMONY and ONE local contribution, names tools/verify_circuit_parameters.py, gives the size of each proving file and, for
     the files that the rule leaves out, says that they are assets of the release fetched by `make parameters`; the two Level B pages carry the upstream notices (names, repositories, commits, licences, nested
     repositories) of exactly the vendored circuits that their circuit includes (found by the second scan) and the other six pages carry none; in the master tree each page equals what the maker writes.
  6. THE SENTENCES: the README says that the proving parameters are for development only, that they come from a single local setup contribution and that this is not a public ceremony; the two package
     descriptions say development parameters and not independently reviewed.
  7. THE ASSETS: the names of the release assets are the names of the 16 proving files that the records name, unique across the records; the default address of the assets is the release of this repository
     under the tag of the package version (the npm manifest and `__version__` agree); the Makefile has the targets that fetch, check and prepare the assets and they call the fetch tool.
  8. NEGATIVE CONTROLS: planted damage (a page, a record, a file, a verification key, the manifest, the README, a version, a Makefile target) is refused by the check named, and the real files pass.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_8_gates.py) runs them against private copies of the files with one planted defect each.

Artifact: evidence/phase_c8_6_parameter_provenance_view.json
Approximate runtime: 20 to 60 seconds (about 1.5 GB of keys are hashed when the checkout holds them).
"""
import atexit
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import release_to_github_directory as release_tool  # noqa: E402  (its glob rules are the release's one definition of what a manifest pattern means)

RECORD_FORMAT_NAME = "airs-zkpr-parameter-files-record-v1"
NAMES_OF_THE_EIGHT_PARAMETER_DIRECTORIES = (
  "r1-level-b-p256-hardware-key", "r1-level-b-rsa-2048-hardware-key", "r1-scoped-nickname-presentation", "r2-list-membership-property-proof",
  "r4-speed-limit-numbered-tickets", "r5-sealed-identifier-for-disclosure-agent", "r8-invisible-reputation-16-marks", "r8-invisible-reputation-64-marks")
NAMES_OF_THE_FILES_THAT_EVERY_PARAMETER_DIRECTORY_HOLDS = ("PROVENANCE.md", "parameter_files_record.json", "verification_key.json")
NUMBER_OF_BYTES_FROM_WHICH_A_PROVING_FILE_IS_LEFT_OUT_OF_THE_REPOSITORY = 10 * 1024 * 1024
SUFFIXES_OF_THE_PROVING_FILES = (".zkey", ".wasm")
SUFFIXES_OF_THE_FILES_THAT_A_MANIFEST_MAY_LEAVE_OUT_OF_PARAMETERS_BESIDES_PROVING_FILES = (".ptau", ".part", ".DS_Store", ".pyc")
RELATIVE_PATH_OF_THE_FETCH_TOOL = "tools/fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py"
RELATIVE_PATH_OF_THE_RELEASE_MANIFEST = "release/release_manifest.json"
URL_OF_THE_REPOSITORY = "https://github.com/1id-com/airs-zero-knowledge-privacy-recipes"
NAME_OF_THE_SENTENCE_THAT_THE_PAGES_OPEN_WITH = "**DEVELOPMENT ONLY, NOT A CEREMONY.**"
TEXT_THAT_A_PAGE_SAYS_ABOUT_A_FILE_THAT_THE_RELEASE_LEAVES_OUT = "too large to keep in the repository"
HEADING_OF_THE_UPSTREAM_SECTION_OF_A_PAGE = "## Upstream circuits inside this circuit"
USER_AGENT_THAT_THE_FETCH_TOOL_SENDS = "airs-zkpr-fetch-the-proving-keys/1"
HEADER_NAMES_THAT_CARRY_A_CREDENTIAL = ("authorization", "cookie", "proxy-authorization", "x-api-key")
A_PASSWORD_THAT_MUST_NEVER_BE_ECHOED = "pa55word-TEST-DATA-never-echo-this"
NUMBER_OF_THE_PROVING_FILES_NAMED_BY_THE_RECORDS = 16
STATE_OF_THE_RUN: Dict[str, Any] = {}


def require(condition: bool, message: str) -> None:
  if not condition:
    raise AssertionError(message)


# ================================================================================================================================================ reading the files of a tree

def sha256_hexadecimal_of_a_file(path: Path) -> str:
  digest = hashlib.sha256()
  with path.open("rb") as stream:
    while True:
      piece = stream.read(1024 * 1024)
      if not piece:
        return digest.hexdigest()
      digest.update(piece)


def read_a_json_file(path: Path) -> Any:
  return json.loads(path.read_text(encoding="utf-8"))


def list_the_parameter_directories_that_the_build_list_names(project_root: Path) -> List[Tuple[str, str]]:
  """(directory name, circuit name) of every entry of circuits/circuit_build_list.json that has a parameters directory."""
  entries = read_a_json_file(project_root / "circuits" / "circuit_build_list.json")["circuits"]
  return sorted((str(entry["parameters_directory"]), str(entry["name"])) for entry in entries if "parameters_directory" in entry)


def read_the_record_of_a_directory(project_root: Path, directory_name: str) -> Dict[str, Any]:
  return read_a_json_file(project_root / "parameters" / directory_name / "parameter_files_record.json")


def read_the_pages_and_records_of_the_eight_directories(project_root: Path) -> List[Tuple[str, str, Dict[str, Any], str]]:
  """(directory name, circuit name, record, page text) in the order of the directory names."""
  result = []
  for directory_name, circuit_name in list_the_parameter_directories_that_the_build_list_names(project_root):
    page_path = project_root / "parameters" / directory_name / "PROVENANCE.md"
    require(page_path.is_file(), f"parameters/{directory_name}/PROVENANCE.md does not exist")
    result.append((directory_name, circuit_name, read_the_record_of_a_directory(project_root, directory_name), page_path.read_text(encoding="utf-8")))
  return result


def read_the_text_of_the_readme_of_the_tree(project_root: Path) -> Tuple[str, str]:
  """(file name, text): the master README of the master tree, or the README.md that the human keeps in the release repository."""
  for candidate_name in ("github-README.md", "README.md"):
    if (project_root / candidate_name).is_file():
      return candidate_name, (project_root / candidate_name).read_text(encoding="utf-8")
  raise AssertionError("neither github-README.md nor README.md exists")


def compile_the_patterns_of_the_release_manifest(project_root: Path) -> Optional[Tuple[List[Any], List[Any]]]:
  manifest_path = project_root / RELATIVE_PATH_OF_THE_RELEASE_MANIFEST
  if not manifest_path.is_file():
    return None
  manifest = read_a_json_file(manifest_path)
  include_patterns = [release_tool.convert_glob_pattern_to_regular_expression(text) for text in manifest["include"]]
  exclude_patterns = [release_tool.convert_glob_pattern_to_regular_expression(text) for text in manifest["exclude"]]
  return include_patterns, exclude_patterns


def tell_whether_a_manifest_carries_a_path(patterns: Tuple[List[Any], List[Any]], relative_path_with_slashes: str) -> bool:
  include_patterns, exclude_patterns = patterns
  return any(pattern.match(relative_path_with_slashes) for pattern in include_patterns) and not any(pattern.match(relative_path_with_slashes) for pattern in exclude_patterns)


# ================================================================================================================================================ check 1

def check_1_the_eight_directories_or_raise(project_root: Path, evidence: Dict[str, Any]) -> None:
  pairs = list_the_parameter_directories_that_the_build_list_names(project_root)
  names_in_the_build_list = [name for name, _ in pairs]
  require(names_in_the_build_list == sorted(NAMES_OF_THE_EIGHT_PARAMETER_DIRECTORIES), f"the build list names the parameter directories {names_in_the_build_list}, the contract view expects {sorted(NAMES_OF_THE_EIGHT_PARAMETER_DIRECTORIES)}")
  names_on_the_disk = sorted(path.name for path in (project_root / "parameters").iterdir() if path.is_dir())
  require(names_on_the_disk == names_in_the_build_list, f"the directories under parameters/ are {names_on_the_disk}, the build list names {names_in_the_build_list}")
  require((project_root / "tools" / "verify_circuit_parameters.py").is_file(), "tools/verify_circuit_parameters.py, which every provenance page names, does not exist")
  summaries = []
  for directory_name, circuit_name in pairs:
    directory = project_root / "parameters" / directory_name
    for required_file_name in NAMES_OF_THE_FILES_THAT_EVERY_PARAMETER_DIRECTORY_HOLDS:
      require((directory / required_file_name).is_file(), f"parameters/{directory_name}/{required_file_name} does not exist")
    record = read_the_record_of_a_directory(project_root, directory_name)
    require(record.get("record_format") == RECORD_FORMAT_NAME, f"{directory_name}: the record's format is {record.get('record_format')!r}, not {RECORD_FORMAT_NAME!r}")
    require(record.get("parameters_directory") == directory_name, f"{directory_name}: the record names the directory {record.get('parameters_directory')!r}")
    require(record.get("circuit_name") == circuit_name, f"{directory_name}: the record names the circuit {record.get('circuit_name')!r}, the build list names {circuit_name!r}")
    names_of_the_three_files = sorted([circuit_name + ".wasm", circuit_name + ".zkey", "verification_key.json"])
    require(sorted(record["installed_files_sha256"]) == names_of_the_three_files, f"{directory_name}: the record's hashes name {sorted(record['installed_files_sha256'])}, not {names_of_the_three_files}")
    require(sorted(record["installed_file_bytes"]) == sorted([circuit_name + ".wasm", circuit_name + ".zkey"]), f"{directory_name}: the record's sizes name {sorted(record['installed_file_bytes'])}")
    for file_name, recorded_hash in record["installed_files_sha256"].items():
      require(re.fullmatch(r"[0-9a-f]{64}", str(recorded_hash)) is not None, f"{directory_name}: the hash of {file_name} is not 64 lower-case hexadecimal digits")
    for file_name, recorded_size in record["installed_file_bytes"].items():
      require(isinstance(recorded_size, int) and not isinstance(recorded_size, bool) and recorded_size > 0, f"{directory_name}: the size of {file_name} is not a positive integer")
    require((project_root / str(record["main_source"])).is_file(), f"{directory_name}: the main source {record['main_source']} does not exist")
    require(str(record.get("setup_kind", "")).startswith("DEVELOPMENT ONLY, NOT A CEREMONY"), f"{directory_name}: the record does not call the setup 'DEVELOPMENT ONLY, NOT A CEREMONY' (it says {record.get('setup_kind')!r})")
    verification_key = read_a_json_file(directory / "verification_key.json")
    require(verification_key.get("protocol") == "groth16" and verification_key.get("curve") == "bn128", f"{directory_name}: the verification key is not a Groth16 key on bn128")
    number_of_public_signals = int(record["public_input_count"]) + int(record["output_count"])
    require(int(verification_key["nPublic"]) == number_of_public_signals, f"{directory_name}: the verification key has {verification_key['nPublic']} public signals, the record says {number_of_public_signals} (public inputs plus outputs)")
    summaries.append({"directory": directory_name, "circuit": circuit_name, "public_signals": number_of_public_signals, "constraints": record["constraint_count"]})
  evidence["check_1_directories"] = summaries
  print(f"      {len(summaries)} directories, each with its page, record and verification key; setups all called DEVELOPMENT ONLY, NOT A CEREMONY")


# ================================================================================================================================================ check 2

def check_2_the_records_equal_the_files_or_raise(project_root: Path, evidence: Dict[str, Any]) -> None:
  rows = []
  for directory_name, circuit_name in list_the_parameter_directories_that_the_build_list_names(project_root):
    record = read_the_record_of_a_directory(project_root, directory_name)
    for file_name, recorded_hash in sorted(record["installed_files_sha256"].items()):
      path = project_root / "parameters" / directory_name / file_name
      recorded_size = record["installed_file_bytes"].get(file_name)
      if not path.is_file():
        require(file_name.endswith(SUFFIXES_OF_THE_PROVING_FILES), f"parameters/{directory_name}/{file_name} is absent, and only a proving file ({', '.join(SUFFIXES_OF_THE_PROVING_FILES)}) may be absent")
        rows.append({"directory": directory_name, "file": file_name, "recorded_bytes": recorded_size, "state": "absent", "how_to_get_it": "make parameters (or: python " + RELATIVE_PATH_OF_THE_FETCH_TOOL + ")"})
        continue
      if recorded_size is not None:
        require(path.stat().st_size == recorded_size, f"parameters/{directory_name}/{file_name} has {path.stat().st_size} bytes, the record says {recorded_size}")
      require(sha256_hexadecimal_of_a_file(path) == recorded_hash, f"parameters/{directory_name}/{file_name} does not equal the record: its SHA-256 is not {recorded_hash}")
      rows.append({"directory": directory_name, "file": file_name, "recorded_bytes": recorded_size, "state": "present and equal to its record"})
  stray_part_files = sorted(str(path.relative_to(project_root)) for path in (project_root / "parameters").rglob("*.part"))
  require(not stray_part_files, f"a half-downloaded file is left behind: {stray_part_files}")
  names_of_the_proving_files = [row for row in rows if row["file"].endswith(SUFFIXES_OF_THE_PROVING_FILES)]
  require(len(names_of_the_proving_files) == NUMBER_OF_THE_PROVING_FILES_NAMED_BY_THE_RECORDS, f"the records name {len(names_of_the_proving_files)} proving files, the contract view expects {NUMBER_OF_THE_PROVING_FILES_NAMED_BY_THE_RECORDS}")
  absent = [row for row in rows if row["state"] == "absent"]
  evidence["check_2_files"] = rows
  evidence["check_2_number_of_absent_proving_files"] = len(absent)
  print(f"      {len(rows) - len(absent)} files present and equal to their record, {len(absent)} proving files absent (named with the command that fetches them)")


# ================================================================================================================================================ check 3

def check_3_the_rule_that_decides_what_a_checkout_carries_or_raise(project_root: Path, evidence: Dict[str, Any]) -> None:
  patterns = compile_the_patterns_of_the_release_manifest(project_root)
  rows = []
  names_of_the_proving_files_that_the_records_leave_out = set()
  for directory_name, circuit_name in list_the_parameter_directories_that_the_build_list_names(project_root):
    record = read_the_record_of_a_directory(project_root, directory_name)
    for file_name, recorded_size in sorted(record["installed_file_bytes"].items()):
      relative_path = f"parameters/{directory_name}/{file_name}"
      must_be_carried = recorded_size < NUMBER_OF_BYTES_FROM_WHICH_A_PROVING_FILE_IS_LEFT_OUT_OF_THE_REPOSITORY
      if not must_be_carried:
        names_of_the_proving_files_that_the_records_leave_out.add(relative_path)
      if must_be_carried:
        require((project_root / relative_path).is_file(), f"{relative_path} has {recorded_size} bytes, under the {NUMBER_OF_BYTES_FROM_WHICH_A_PROVING_FILE_IS_LEFT_OUT_OF_THE_REPOSITORY} that the rule allows, so every checkout carries it, and it is not here")
      row = {"file": relative_path, "recorded_bytes": recorded_size, "the_rule_says": "carried" if must_be_carried else "left out and fetched"}
      if patterns is not None:
        carried_by_the_manifest = tell_whether_a_manifest_carries_a_path(patterns, relative_path)
        require(carried_by_the_manifest == must_be_carried, f"{relative_path}: the rule says {row['the_rule_says']}, but the release manifest {'carries' if carried_by_the_manifest else 'leaves it out'}")
        row["the_manifest_says"] = "carried" if carried_by_the_manifest else "left out"
      rows.append(row)
    if patterns is not None:
      for always_carried_name in NAMES_OF_THE_FILES_THAT_EVERY_PARAMETER_DIRECTORY_HOLDS:
        relative_path = f"parameters/{directory_name}/{always_carried_name}"
        require(tell_whether_a_manifest_carries_a_path(patterns, relative_path), f"{relative_path} must always be carried, and the release manifest does not carry it")
  evidence["check_3_rows"] = rows
  if patterns is None:
    evidence["check_3_release_manifest"] = "not checked: this checkout has no release/release_manifest.json (a release checkout); the rule was checked against the files that are present"
    print("      (no release manifest in this checkout: the rule was checked against the files that are present)")
    return
  evidence["check_3_release_manifest"] = "checked"
  files_that_the_manifest_leaves_out_and_that_the_rule_does_not = []
  for path in sorted((project_root / "parameters").rglob("*")):
    if not path.is_file():
      continue
    relative_path = str(path.relative_to(project_root)).replace(os.sep, "/")
    if tell_whether_a_manifest_carries_a_path(patterns, relative_path):
      continue
    if relative_path in names_of_the_proving_files_that_the_records_leave_out or relative_path.endswith(SUFFIXES_OF_THE_FILES_THAT_A_MANIFEST_MAY_LEAVE_OUT_OF_PARAMETERS_BESIDES_PROVING_FILES) or "__pycache__" in relative_path:
      continue
    files_that_the_manifest_leaves_out_and_that_the_rule_does_not.append(relative_path)
  require(not files_that_the_manifest_leaves_out_and_that_the_rule_does_not, f"the release manifest leaves out files of parameters/ that no record names as too large: {files_that_the_manifest_leaves_out_and_that_the_rule_does_not}")
  manifest_patterns_text = read_a_json_file(project_root / RELATIVE_PATH_OF_THE_RELEASE_MANIFEST)["exclude"]
  require("**/*.ptau" in manifest_patterns_text, "the release manifest does not leave out the powers-of-tau files (**/*.ptau)")
  left_out_count = len(names_of_the_proving_files_that_the_records_leave_out)
  print(f"      the rule and the manifest agree for {len(rows)} files: {left_out_count} are left out and fetched, the rest are carried")


# ================================================================================================================================================ check 4: the fetch tool through its command line

class StateOfTheAssetServer:
  """What the server of this gate serves and what it has been asked. `behaviour_by_asset_name` says how to answer a request for a name; the default is the right bytes."""

  def __init__(self) -> None:
    self.assets_by_name: Dict[str, bytes] = {}
    self.behaviour_by_asset_name: Dict[str, str] = {}
    self.requests: List[Dict[str, Any]] = []
    self.lock = threading.Lock()

  def forget_the_requests_so_far(self) -> None:
    with self.lock:
      self.requests.clear()

  def copy_of_the_requests(self) -> List[Dict[str, Any]]:
    with self.lock:
      return list(self.requests)


def make_the_request_handler_class(state: StateOfTheAssetServer) -> Any:
  class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *arguments: Any) -> None:  # the gate prints what it needs; the server is silent
      return

    def send_the_body(self, body: bytes, declared_length: Optional[int] = None, send_only_this_many_bytes: Optional[int] = None) -> None:
      self.send_response(200)
      self.send_header("Content-Type", "application/octet-stream")
      self.send_header("Content-Length", str(len(body) if declared_length is None else declared_length))
      self.send_header("Connection", "close")
      self.end_headers()
      self.wfile.write(body if send_only_this_many_bytes is None else body[:send_only_this_many_bytes])
      self.wfile.flush()
      self.close_connection = True

    def do_GET(self) -> None:
      with state.lock:
        state.requests.append({"method": "GET", "path": self.path, "headers": {key.lower(): value for key, value in self.headers.items()}})
      path = urllib.parse.unquote(self.path)
      if path.startswith("/redirected/"):
        body = state.assets_by_name.get(path[len("/redirected/"):])
        if body is None:
          self.send_error(404)
          return
        self.send_the_body(body)
        return
      if not path.startswith("/assets/"):
        self.send_error(404)
        return
      name = path[len("/assets/"):]
      body = state.assets_by_name.get(name)
      behaviour = state.behaviour_by_asset_name.get(name, "right bytes")
      if body is None or behaviour == "not found":
        self.send_error(404)
      elif behaviour == "right bytes":
        self.send_the_body(body)
      elif behaviour == "one wrong byte":
        self.send_the_body(bytes([body[0] ^ 1]) + body[1:])
      elif behaviour == "too few bytes":
        shorter = body[:len(body) // 2]
        self.send_the_body(shorter)
      elif behaviour == "too many bytes":
        self.send_the_body(body + b"EXTRA-TEST-DATA")
      elif behaviour == "redirect":
        self.send_response(302)
        self.send_header("Location", "/redirected/" + urllib.parse.quote(name))
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
      elif behaviour == "dropped connection":
        self.send_the_body(body, declared_length=len(body), send_only_this_many_bytes=len(body) // 2)
      else:
        raise AssertionError(f"the gate's server does not know the behaviour {behaviour!r}")

  return Handler


class RunningAssetServer:
  def __init__(self) -> None:
    self.state = StateOfTheAssetServer()
    self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_the_request_handler_class(self.state))
    self.port = int(self.httpd.server_address[1])
    self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
    self.thread.start()
    self.has_been_stopped = False

  def base_url(self) -> str:
    return f"http://127.0.0.1:{self.port}/assets/"

  def stop(self) -> None:
    if self.has_been_stopped:  # called from the end of check 4 and again by atexit, in case check 4 never got there
      return
    self.has_been_stopped = True
    self.httpd.shutdown()
    self.httpd.server_close()
    self.thread.join(timeout=10)


def make_bytes_of_a_given_length_from_a_label(label: str, length: int) -> bytes:
  """TEST DATA: a counter run through SHA-256, so every file of the synthetic world differs from every other and can be recomputed."""
  blocks = []
  counter = 0
  number_of_bytes_made_so_far = 0  # a running total: summing the blocks again at each step took minutes for the 4 MiB file of the lines-of-progress case (q) of check 4
  while number_of_bytes_made_so_far < length:
    block = hashlib.sha256(f"{label}/{counter}".encode()).digest()
    blocks.append(block)
    number_of_bytes_made_so_far += len(block)
    counter += 1
  return b"".join(blocks)[:length]


SYNTHETIC_LAYOUT = {"set_alpha": ("circuit_alpha", 3000, 200_000), "set_beta": ("circuit_beta", 4096, 150_000)}


def write_the_record_of_a_synthetic_directory(directory: Path, circuit_name: str, assets_by_name: Dict[str, bytes], overrides: Optional[Dict[str, Any]] = None) -> None:
  hashes = {name: hashlib.sha256(assets_by_name[name]).hexdigest() for name in (circuit_name + ".wasm", circuit_name + ".zkey")}
  hashes["verification_key.json"] = hashlib.sha256(b"{}").hexdigest()
  record: Dict[str, Any] = {"record_format": RECORD_FORMAT_NAME, "installed_files_sha256": hashes,
                            "installed_file_bytes": {name: len(assets_by_name[name]) for name in (circuit_name + ".wasm", circuit_name + ".zkey")}}
  if overrides:
    record.update(overrides)
  (directory / "parameter_files_record.json").write_text(json.dumps(record, indent=2), encoding="utf-8")


def make_a_synthetic_parameters_world(base_directory: Path, install_the_files: bool, layout: Optional[Dict[str, Tuple[str, int, int]]] = None) -> Tuple[Path, Dict[str, bytes]]:
  """Parameter directories with records (two, from SYNTHETIC_LAYOUT, unless a layout is given), and (when asked) their proving files. Returns the parameters root and the content of every asset."""
  parameters_root = base_directory / "parameters"
  assets_by_name: Dict[str, bytes] = {}
  for directory_name, (circuit_name, wasm_size, zkey_size) in (SYNTHETIC_LAYOUT if layout is None else layout).items():
    directory = parameters_root / directory_name
    directory.mkdir(parents=True)
    assets_by_name[circuit_name + ".wasm"] = make_bytes_of_a_given_length_from_a_label(circuit_name + ".wasm", wasm_size)
    assets_by_name[circuit_name + ".zkey"] = make_bytes_of_a_given_length_from_a_label(circuit_name + ".zkey", zkey_size)
    write_the_record_of_a_synthetic_directory(directory, circuit_name, assets_by_name)
    (directory / "verification_key.json").write_bytes(b"{}")
    if install_the_files:
      for name in (circuit_name + ".wasm", circuit_name + ".zkey"):
        (directory / name).write_bytes(assets_by_name[name])
  return parameters_root, assets_by_name


def run_the_fetch_tool_as_a_user_does(arguments: Sequence[str], working_directory: Path) -> Tuple[int, str]:
  environment = {key: value for key, value in os.environ.items() if not key.lower().endswith("_proxy")}
  environment["NO_PROXY"] = "127.0.0.1,localhost"
  completed = subprocess.run([sys.executable, str(PROJECT_ROOT / RELATIVE_PATH_OF_THE_FETCH_TOOL), *arguments], cwd=working_directory, env=environment, capture_output=True, text=True, timeout=180)
  return completed.returncode, completed.stdout + completed.stderr


def list_the_files_of_a_directory_tree(root: Path) -> List[str]:
  return sorted(str(path.relative_to(root)).replace(os.sep, "/") for path in root.rglob("*") if path.is_file())


class CaseRecorder:
  """Records what each case of check 4 did and refuses the first that did not do what it must."""

  def __init__(self) -> None:
    self.cases: List[Dict[str, Any]] = []

  def expect(self, case_name: str, exit_status: int, output: str, expected_exit_status: Any, must_say: Sequence[str] = (), must_not_say: Sequence[str] = ()) -> None:
    acceptable_exit_statuses = expected_exit_status if isinstance(expected_exit_status, tuple) else (expected_exit_status,)
    require(exit_status in acceptable_exit_statuses, f"case '{case_name}': the fetch tool exited with {exit_status}, expected {expected_exit_status}; it said:\n{output}")
    for fragment in must_say:
      require(fragment in output, f"case '{case_name}': the output does not say {fragment!r}; it said:\n{output}")
    for fragment in must_not_say:
      require(fragment not in output, f"case '{case_name}': the output says {fragment!r}, which it must not; it said:\n{output}")
    self.cases.append({"case": case_name, "exit_status": exit_status, "first_line_of_output": (output.strip().splitlines() or [""])[0][:200]})


def arguments_for_the_server(parameters_root: Path, server: RunningAssetServer, extra: Sequence[str] = ()) -> List[str]:
  return ["--parameters-directory", str(parameters_root), "--base-url", server.base_url(), "--allow-an-insecure-test-server", *extra]


def check_4_the_fetch_tool_through_its_command_line_or_raise(project_root: Path, evidence: Dict[str, Any]) -> None:
  require((PROJECT_ROOT / RELATIVE_PATH_OF_THE_FETCH_TOOL).is_file(), f"{RELATIVE_PATH_OF_THE_FETCH_TOOL} does not exist")
  recorder = CaseRecorder()
  server = RunningAssetServer()
  atexit.register(server.stop)
  temporary_directory = Path(tempfile.mkdtemp(prefix="airs_zkpr_c8_6_fetch_"))
  try:
    def fresh_world(name: str, install_the_files: bool = False) -> Tuple[Path, Path, Dict[str, bytes]]:
      world_directory = temporary_directory / name
      world_directory.mkdir()
      parameters_root, assets_by_name = make_a_synthetic_parameters_world(world_directory, install_the_files)
      server.state.assets_by_name = dict(assets_by_name)
      server.state.behaviour_by_asset_name = {}
      server.state.forget_the_requests_so_far()
      return world_directory, parameters_root, assets_by_name

    names_in_fetch_order = ["set_alpha/circuit_alpha.wasm", "set_alpha/circuit_alpha.zkey", "set_beta/circuit_beta.wasm", "set_beta/circuit_beta.zkey"]

    # (a) --check with every proving file absent: exit 1, every file named ABSENT, no request leaves the tool.
    world, root, assets = fresh_world("check_absent")
    status, output = run_the_fetch_tool_as_a_user_does(["--check", "--parameters-directory", str(root)], world)
    recorder.expect("--check with every proving file absent", status, output, 1, [f"ABSENT  {name}" for name in names_in_fetch_order])
    require(server.state.copy_of_the_requests() == [], "--check made a network request")

    # (b) the fetch: exit 0, four files installed that equal the assets byte for byte, no credential sent, one request per file.
    world, root, assets = fresh_world("fetch_everything")
    status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server), world)
    recorder.expect("the fetch of every file", status, output, 0, [f"OK      {name} installed (size and SHA-256 equal the record)" for name in names_in_fetch_order])
    for directory_name, (circuit_name, _wasm_size, _zkey_size) in SYNTHETIC_LAYOUT.items():
      for suffix in (".wasm", ".zkey"):
        require((root / directory_name / (circuit_name + suffix)).read_bytes() == assets[circuit_name + suffix], f"the installed {circuit_name + suffix} is not the asset byte for byte")
    require(not [name for name in list_the_files_of_a_directory_tree(root) if name.endswith(".part")], "a .part file is left behind after a successful fetch")
    requests = server.state.copy_of_the_requests()
    require(sorted(request["path"] for request in requests) == sorted("/assets/" + name.split("/")[1] for name in names_in_fetch_order), f"the requests were {[request['path'] for request in requests]}")
    for request in requests:
      for header_name in HEADER_NAMES_THAT_CARRY_A_CREDENTIAL:
        require(header_name not in request["headers"], f"the fetch tool sent the header {header_name!r}")
      require(request["headers"].get("user-agent") == USER_AGENT_THAT_THE_FETCH_TOOL_SENDS, f"the user agent was {request['headers'].get('user-agent')!r}")

    # (c) the second run downloads nothing and says that each file equals its record; (d) --check then agrees.
    server.state.forget_the_requests_so_far()
    status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server), world)
    recorder.expect("a second fetch downloads nothing", status, output, 0, [f"OK      {name} (" for name in names_in_fetch_order], ["FETCH"])
    require(server.state.copy_of_the_requests() == [], "the second run made a request although every file was present and correct")
    status, output = run_the_fetch_tool_as_a_user_does(["--check", "--parameters-directory", str(root)], world)
    recorder.expect("--check with every file present", status, output, 0, [f"OK      {name} (" for name in names_in_fetch_order])

    # (e) the downloads that are not the recorded file: the bad file is never installed and no half file stays. A refusal for integrity (exit 2) stops the tool at that file, so only the file before it
    # is installed; a failure to fetch (a 404, exit 1) goes on with the next files, which arrive right. (Whether a connection dropped half way is an exit 1 or an exit 2 depends on the Python version:
    # the library raises IncompleteRead in some versions and returns a short body in others, which the tool then refuses by its size; both are refusals to install, and the gate accepts both.)
    only_the_first_file = ["set_alpha/circuit_alpha.wasm"]
    every_file_but_the_one_that_failed = ["set_alpha/circuit_alpha.wasm", "set_beta/circuit_beta.wasm", "set_beta/circuit_beta.zkey"]
    for case_name, behaviour, expected_status, fragments in (
        ("a download with one wrong byte", "one wrong byte", 2, ["REFUSED", "SHA-256 of what arrived"]),
        ("a download with too few bytes", "too few bytes", 2, ["REFUSED", "bytes arrived", "nothing was installed"]),
        ("a download with too many bytes", "too many bytes", 2, ["REFUSED", "more than the recorded"]),
        ("an asset that is not there (404)", "not found", 1, ["FAILED", "404"]),
        ("a connection that is dropped half way", "dropped connection", (1, 2), [])):
      world, root, assets = fresh_world("download_" + behaviour.replace(" ", "_"))
      server.state.behaviour_by_asset_name = {"circuit_alpha.zkey": behaviour}
      status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server), world)
      recorder.expect(case_name, status, output, expected_status, fragments)
      require("FAILED" in output or "REFUSED" in output, f"after '{case_name}' the output says neither FAILED nor REFUSED:\n{output}")
      installed = [name for name in list_the_files_of_a_directory_tree(root) if name.endswith((".wasm", ".zkey", ".part"))]
      expected_installed = only_the_first_file if status == 2 else every_file_but_the_one_that_failed
      require(installed == expected_installed, f"after '{case_name}' (exit {status}) the proving files in the tree are {installed}, expected {expected_installed}: the bad file must not be installed, and no .part file may be left")
      for installed_name in installed:
        require((root / installed_name).read_bytes() == assets[installed_name.split("/")[1]], f"after '{case_name}' the file {installed_name}, which arrived right, is damaged")

    # (f) a redirect (the release assets of GitHub are served by a redirect) is followed and the bytes are still checked.
    world, root, assets = fresh_world("redirect")
    server.state.behaviour_by_asset_name = {"circuit_alpha.zkey": "redirect"}
    status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server), world)
    recorder.expect("an asset that is served through a redirect", status, output, 0, ["OK      set_alpha/circuit_alpha.zkey installed"])
    require((root / "set_alpha" / "circuit_alpha.zkey").read_bytes() == assets["circuit_alpha.zkey"], "the file fetched through a redirect is not the asset")
    require(any(request["path"].startswith("/redirected/") for request in server.state.copy_of_the_requests()), "the redirect was not followed")
    world, root, assets = fresh_world("redirect_to_wrong_bytes")
    server.state.assets_by_name = dict(assets)
    server.state.assets_by_name["circuit_alpha.zkey"] = bytes([assets["circuit_alpha.zkey"][0] ^ 1]) + assets["circuit_alpha.zkey"][1:]
    server.state.behaviour_by_asset_name = {"circuit_alpha.zkey": "redirect"}
    status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server), world)
    recorder.expect("a redirect to a file with one wrong byte", status, output, 2, ["REFUSED", "SHA-256 of what arrived"])
    require(not (root / "set_alpha" / "circuit_alpha.zkey").exists(), "a file that arrived through a redirect with a wrong byte was installed")

    # (g) a present file that is not the recorded one is refused and left as it is, by --check and by a fetch; it is never overwritten from the server.
    for case_name, damage, expected_state in (("a present file with one wrong byte", "flip", "WRONG_CONTENT"), ("a present file with one byte too few", "cut", "WRONG_SIZE")):
      world, root, assets = fresh_world("present_" + expected_state.lower(), install_the_files=True)
      victim = root / "set_alpha" / "circuit_alpha.zkey"
      damaged_bytes = bytes([assets["circuit_alpha.zkey"][0] ^ 1]) + assets["circuit_alpha.zkey"][1:] if damage == "flip" else assets["circuit_alpha.zkey"][:-1]
      victim.write_bytes(damaged_bytes)
      for mode_name, mode_arguments in (("--check", ["--check", "--parameters-directory", str(root)]), ("a fetch", arguments_for_the_server(root, server))):
        server.state.forget_the_requests_so_far()
        status, output = run_the_fetch_tool_as_a_user_does(mode_arguments, world)
        recorder.expect(f"{case_name}, by {mode_name}", status, output, 2, ["REFUSED", f"({expected_state})", "it is left as it is"])
        require(victim.read_bytes() == damaged_bytes, f"{case_name}: the tool changed the file that it refused")
        require(server.state.copy_of_the_requests() == [], f"{case_name}: the tool went to the network for a file that is present")

    # (h) --only fetches the named directory and refuses a name that is not one.
    world, root, assets = fresh_world("only")
    status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server, ["--only", "set_beta"]), world)
    recorder.expect("--only with one directory", status, output, 0, ["set_beta/circuit_beta.zkey installed"], ["set_alpha"])
    require(list_the_files_of_a_directory_tree(root / "set_alpha") == ["parameter_files_record.json", "verification_key.json"], "--only set_beta changed set_alpha")
    require(sorted(request["path"] for request in server.state.copy_of_the_requests()) == ["/assets/circuit_beta.wasm", "/assets/circuit_beta.zkey"], "--only set_beta fetched something else")
    status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server, ["--only", "set_gamma"]), world)
    recorder.expect("--only with a name that is not a parameter directory", status, output, 2, ["REFUSED", "set_gamma", "set_alpha, set_beta"])

    # (i) base URLs that are refused, before anything is fetched and without echoing a password.
    world, root, assets = fresh_world("refused_base_urls")
    refused_urls = (
      ("a base URL that is http to another host", ["--parameters-directory", str(root), "--base-url", "http://example.invalid/assets/", "--allow-an-insecure-test-server"], ["REFUSED", "must be https"]),
      ("a local http server without the flag that allows it", ["--parameters-directory", str(root), "--base-url", server.base_url()], ["REFUSED", "must be https"]),
      ("a password in an https base URL", ["--parameters-directory", str(root), "--base-url", f"https://someone:{A_PASSWORD_THAT_MUST_NEVER_BE_ECHOED}@example.invalid/assets/"], ["REFUSED", "must not carry a user name or a password"]),
      ("a password in a local http base URL", ["--parameters-directory", str(root), "--base-url", f"http://someone:{A_PASSWORD_THAT_MUST_NEVER_BE_ECHOED}@127.0.0.1:{server.port}/assets/", "--allow-an-insecure-test-server"], ["REFUSED", "must not carry a user name or a password"]),
      # a user name alone and a password alone are credentials too (found by gate C8.6's own mutation run: a tool that refused only a URL that carries both passed every case above)
      ("a user name without a password in an https base URL", ["--parameters-directory", str(root), "--base-url", "https://someone@example.invalid/assets/"], ["REFUSED", "must not carry a user name or a password"]),
      ("a password without a user name in an https base URL", ["--parameters-directory", str(root), "--base-url", f"https://:{A_PASSWORD_THAT_MUST_NEVER_BE_ECHOED}@example.invalid/assets/"], ["REFUSED", "must not carry a user name or a password"]),
      ("a user name without a password in a local http base URL", ["--parameters-directory", str(root), "--base-url", f"http://someone@127.0.0.1:{server.port}/assets/", "--allow-an-insecure-test-server"], ["REFUSED", "must not carry a user name or a password"]))
    for case_name, refused_arguments, fragments in refused_urls:
      server.state.forget_the_requests_so_far()
      status, output = run_the_fetch_tool_as_a_user_does(refused_arguments, world)
      recorder.expect(case_name, status, output, 2, fragments, [A_PASSWORD_THAT_MUST_NEVER_BE_ECHOED, "FETCH"])
      require(server.state.copy_of_the_requests() == [], f"'{case_name}': a request reached the server")
      require(not [name for name in list_the_files_of_a_directory_tree(root) if name.endswith((".wasm", ".zkey", ".part"))], f"'{case_name}': a proving file was written")

    # (j) records that cannot be used.
    world, root, assets = fresh_world("record_with_a_path_as_a_name")
    record_path = root / "set_alpha" / "parameter_files_record.json"
    record = read_a_json_file(record_path)
    record["installed_files_sha256"]["../escape.zkey"] = record["installed_files_sha256"].pop("circuit_alpha.zkey")
    record["installed_file_bytes"]["../escape.zkey"] = record["installed_file_bytes"].pop("circuit_alpha.zkey")
    record_path.write_text(json.dumps(record), encoding="utf-8")
    status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server), world)
    recorder.expect("a record that names a path instead of a file name", status, output, 2, ["REFUSED", "not a plain file name"])
    require(not (world / "escape.zkey").exists() and not (root / "escape.zkey").exists(), "a file was written outside the parameter directory")
    world, root, assets = fresh_world("record_with_a_bad_hash")
    record_path = root / "set_alpha" / "parameter_files_record.json"
    record = read_a_json_file(record_path)
    record["installed_files_sha256"]["circuit_alpha.zkey"] = record["installed_files_sha256"]["circuit_alpha.zkey"].upper()
    record_path.write_text(json.dumps(record), encoding="utf-8")
    status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server), world)
    recorder.expect("a record whose hash is in upper case", status, output, 2, ["REFUSED", "not a SHA-256 in lower case hexadecimal"])
    world, root, assets = fresh_world("record_without_a_size")
    record_path = root / "set_alpha" / "parameter_files_record.json"
    record = read_a_json_file(record_path)
    del record["installed_file_bytes"]["circuit_alpha.zkey"]
    record_path.write_text(json.dumps(record), encoding="utf-8")
    status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server), world)
    recorder.expect("a record without the size of a proving file", status, output, 2, ["REFUSED", "no usable size"])
    world, root, assets = fresh_world("two_records_disagree")
    other_record_path = root / "set_beta" / "parameter_files_record.json"
    other_record = read_a_json_file(other_record_path)
    other_record["installed_files_sha256"]["circuit_alpha.zkey"] = hashlib.sha256(b"another file with the same name").hexdigest()
    other_record["installed_file_bytes"]["circuit_alpha.zkey"] = 777
    other_record_path.write_text(json.dumps(other_record), encoding="utf-8")
    status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server), world)
    recorder.expect("two records that name one file with different content", status, output, 2, ["REFUSED", "two records name circuit_alpha.zkey with different content"])

    # (k) a half file of an earlier run is removed, not resumed.
    world, root, assets = fresh_world("stale_part_file")
    (root / "set_alpha" / "circuit_alpha.zkey.part").write_bytes(b"TEST DATA: the rest of an interrupted download")
    status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server), world)
    recorder.expect("a half file of an earlier run", status, output, 0, ["OK      set_alpha/circuit_alpha.zkey installed"])
    require(not [name for name in list_the_files_of_a_directory_tree(root) if name.endswith(".part")], "the stale .part file is still there")
    require((root / "set_alpha" / "circuit_alpha.zkey").read_bytes() == assets["circuit_alpha.zkey"], "the file installed after a stale .part file is not the asset")

    # (l) --prepare-assets-directory: the names, the list of hashes, and every refusal.
    world, root, assets = fresh_world("prepare", install_the_files=True)
    assets_directory = world / "assets_for_upload"
    status, output = run_the_fetch_tool_as_a_user_does(["--parameters-directory", str(root), "--prepare-assets-directory", str(assets_directory)], world)
    recorder.expect("--prepare-assets-directory with every file right", status, output, 0, ["4 assets and SHA256SUMS written"])
    require(list_the_files_of_a_directory_tree(assets_directory) == sorted(["SHA256SUMS", *assets]), f"the assets directory holds {list_the_files_of_a_directory_tree(assets_directory)}")
    expected_lines = sorted(f"{hashlib.sha256(content).hexdigest()}  {name}" for name, content in assets.items())
    require(sorted((assets_directory / "SHA256SUMS").read_text(encoding="utf-8").splitlines()) == expected_lines, "SHA256SUMS does not hold '<sha-256>  <name>' for each asset")
    for name, content in assets.items():
      require((assets_directory / name).read_bytes() == content, f"the prepared asset {name} is not the file")
    status, output = run_the_fetch_tool_as_a_user_does(["--parameters-directory", str(root), "--prepare-assets-directory", str(assets_directory)], world)
    recorder.expect("--prepare-assets-directory into a directory that is in use", status, output, 2, ["REFUSED", "is not empty"])
    status, output = run_the_fetch_tool_as_a_user_does(["--parameters-directory", str(root), "--prepare-assets-directory", str(root / "set_alpha")], world)
    recorder.expect("--prepare-assets-directory into a parameter directory", status, output, 2, ["REFUSED"])
    (root / "set_beta" / "circuit_beta.zkey").unlink()
    status, output = run_the_fetch_tool_as_a_user_does(["--parameters-directory", str(root), "--prepare-assets-directory", str(world / "assets_two")], world)
    recorder.expect("--prepare-assets-directory with a file absent", status, output, 2, ["REFUSED", "nothing right to upload", "circuit_beta.zkey (ABSENT)"])
    require(not (world / "assets_two").exists(), "an assets directory was made although a file was absent")
    (root / "set_beta" / "circuit_beta.zkey").write_bytes(b"TEST DATA: not the recorded file")
    status, output = run_the_fetch_tool_as_a_user_does(["--parameters-directory", str(root), "--prepare-assets-directory", str(world / "assets_three")], world)
    recorder.expect("--prepare-assets-directory with a wrong file", status, output, 2, ["REFUSED", "nothing right to upload", "circuit_beta.zkey (WRONG_SIZE)"])

    # The cases (m) to (q) were added after the first mutation run of this gate against the fetch tool (11 planted defects survived the cases above; DECISIONS F61): each closes one of them.
    def expect_a_refusal_of_a_damaged_record(case_name: str, world_name: str, damage_to_the_record: Callable[[Dict[str, Any]], None], must_say: Sequence[str]) -> None:
      world, root, assets = fresh_world(world_name)
      record_path = root / "set_alpha" / "parameter_files_record.json"
      record = read_a_json_file(record_path)
      damage_to_the_record(record)
      record_path.write_text(json.dumps(record), encoding="utf-8")
      status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server), world)
      recorder.expect(case_name, status, output, 2, must_say, ["Traceback"])
      require(server.state.copy_of_the_requests() == [], f"'{case_name}': a request reached the server although a record that is refused must stop the tool before anything is fetched")
      require(not [name for name in list_the_files_of_a_directory_tree(root) if name.endswith((".wasm", ".zkey", ".part"))], f"'{case_name}': a proving file was written")

    def rename_the_alpha_zkey_in_the_record(new_name: str) -> Callable[[Dict[str, Any]], None]:
      def damage(record: Dict[str, Any]) -> None:
        record["installed_files_sha256"][new_name] = record["installed_files_sha256"].pop("circuit_alpha.zkey")
        record["installed_file_bytes"][new_name] = record["installed_file_bytes"].pop("circuit_alpha.zkey")
      return damage

    def set_the_size_of_the_alpha_zkey_in_the_record(new_size: Any) -> Callable[[Dict[str, Any]], None]:
      def damage(record: Dict[str, Any]) -> None:
        record["installed_file_bytes"]["circuit_alpha.zkey"] = new_size
      return damage

    # (m) a parameters directory that cannot be used is refused by name: it does not exist, it holds nothing, it holds only a directory that has no record. (An empty list of proving files would
    # otherwise be "every proving file present and correct": a success that checked nothing.) A directory without a record, and a file, beside the parameter directories are not parameter directories.
    world, root, assets = fresh_world("parameters_directory_that_cannot_be_used")
    status, output = run_the_fetch_tool_as_a_user_does(["--check", "--parameters-directory", str(world / "no_such_parameters_directory")], world)
    recorder.expect("a parameters directory that does not exist", status, output, 2, ["REFUSED", "does not exist"], ["Traceback"])
    (world / "an_empty_parameters_directory").mkdir()
    status, output = run_the_fetch_tool_as_a_user_does(["--check", "--parameters-directory", str(world / "an_empty_parameters_directory")], world)
    recorder.expect("a parameters directory that holds nothing", status, output, 2, ["REFUSED", "no parameter_files_record.json was found"], ["Traceback", "OK      "])
    (world / "a_parameters_directory_with_only_a_directory_without_a_record" / "a_directory_without_a_record").mkdir(parents=True)
    status, output = run_the_fetch_tool_as_a_user_does(["--check", "--parameters-directory", str(world / "a_parameters_directory_with_only_a_directory_without_a_record")], world)
    recorder.expect("a parameters directory that holds only a directory without a record", status, output, 2, ["REFUSED", "no parameter_files_record.json was found"], ["Traceback", "OK      "])
    world, root, assets = fresh_world("stray_entries_beside_the_parameter_directories", install_the_files=True)
    (root / "a_directory_without_a_record").mkdir()
    (root / "a_file_beside_the_parameter_directories.txt").write_text("TEST DATA: not a parameter directory", encoding="utf-8")
    status, output = run_the_fetch_tool_as_a_user_does(["--check", "--parameters-directory", str(root)], world)
    recorder.expect("a directory without a record, and a file, beside the parameter directories", status, output, 0, [f"OK      {name} (" for name in names_in_fetch_order], ["Traceback", "a_directory_without_a_record", "a_file_beside"])

    # (n) a record that names a file in a sub-directory, or a file that starts with a dot, is refused before anything is fetched (the name is joined to the parameter directory and to the base URL, so
    # a separator would reach another place; the case (j) above names '../escape.zkey', which both of the tool's conditions refuse, so it cannot tell them apart).
    expect_a_refusal_of_a_damaged_record("a record that names a file in a sub-directory", "record_with_a_name_in_a_sub_directory", rename_the_alpha_zkey_in_the_record("sub_directory/circuit_alpha.zkey"), ["REFUSED", "not a plain file name"])
    expect_a_refusal_of_a_damaged_record("a record that names a file that starts with a dot", "record_with_a_name_that_starts_with_a_dot", rename_the_alpha_zkey_in_the_record(".hidden_circuit_alpha.zkey"), ["REFUSED", "not a plain file name"])

    # (o) a size that cannot be right is refused: zero, negative, not a whole number, a text (the case (j) above takes the size away, which is one way of having none).
    for case_name, world_name, unusable_size in (("a record whose size for a proving file is zero", "record_with_a_size_of_zero", 0), ("a record whose size for a proving file is negative", "record_with_a_negative_size", -5),
                                                 ("a record whose size for a proving file is not a whole number", "record_with_a_fractional_size", 1.5), ("a record whose size for a proving file is a text", "record_with_a_text_as_a_size", "3000")):
      expect_a_refusal_of_a_damaged_record(case_name, world_name, set_the_size_of_the_alpha_zkey_in_the_record(unusable_size), ["REFUSED", "no usable size"])

    # (p) a proving file that needs more room than the disk has (a size that no disk holds, 2 to the power 62) is refused before the server is asked for it; the file before it was fetched right.
    world, root, assets = fresh_world("not_enough_room_on_the_disk")
    record_path = root / "set_alpha" / "parameter_files_record.json"
    record = read_a_json_file(record_path)
    record["installed_file_bytes"]["circuit_alpha.zkey"] = 2 ** 62
    record_path.write_text(json.dumps(record), encoding="utf-8")
    status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server), world)
    recorder.expect("a proving file that needs more room than the disk has", status, output, 2, ["REFUSED", f"circuit_alpha.zkey: {2 ** 62} bytes are needed and only", "are free in"], ["Traceback"])
    require("/assets/circuit_alpha.zkey" not in [request["path"] for request in server.state.copy_of_the_requests()], "the tool asked the server for a file that it had no room for")
    installed_after_the_refusal = [name for name in list_the_files_of_a_directory_tree(root) if name.endswith((".wasm", ".zkey", ".part"))]
    require(installed_after_the_refusal == ["set_alpha/circuit_alpha.wasm"], f"after the refusal for want of room the proving files in the tree are {installed_after_the_refusal}, expected only the file that came before it")

    # (q) the lines of progress, the only sign of life during a download of minutes (the Level B key is 1.2 GB): the tool reads 1 MiB at a time and prints one line for each quarter of a file that the
    # bytes reach, and ONE line when a single piece crosses several quarters. A file of exactly 4 MiB reaches 25, 50, 75 and 100 per cent exactly; a file of 1 MiB and one byte reaches 99 per cent with
    # its first piece (which crosses three quarters at once) and 100 with its last byte. The lines are written out here by hand, not computed.
    world = temporary_directory / "progress_lines"
    world.mkdir()
    root, assets = make_a_synthetic_parameters_world(world, False, {"set_gamma": ("circuit_gamma", 1000, 4 * 1024 * 1024), "set_delta": ("circuit_delta", 1000, 1024 * 1024 + 1)})
    server.state.assets_by_name = dict(assets)
    server.state.behaviour_by_asset_name = {}
    server.state.forget_the_requests_so_far()
    status, output = run_the_fetch_tool_as_a_user_does(arguments_for_the_server(root, server), world)
    recorder.expect("the lines of progress of a fetch", status, output, 0, ["OK      set_delta/circuit_delta.zkey installed", "OK      set_gamma/circuit_gamma.zkey installed"])
    lines_of_progress = [line for line in output.splitlines() if line.startswith("  circuit_")]
    expected_lines_of_progress = ["  circuit_delta.wasm: 100% (1000 of 1000 bytes)", "  circuit_delta.zkey: 99% (1048576 of 1048577 bytes)", "  circuit_delta.zkey: 100% (1048577 of 1048577 bytes)",
                                  "  circuit_gamma.wasm: 100% (1000 of 1000 bytes)", "  circuit_gamma.zkey: 25% (1048576 of 4194304 bytes)", "  circuit_gamma.zkey: 50% (2097152 of 4194304 bytes)",
                                  "  circuit_gamma.zkey: 75% (3145728 of 4194304 bytes)", "  circuit_gamma.zkey: 100% (4194304 of 4194304 bytes)"]
    require(lines_of_progress == expected_lines_of_progress, f"the lines of progress are {lines_of_progress}, expected {expected_lines_of_progress}")
  finally:
    server.stop()
    shutil.rmtree(temporary_directory, ignore_errors=True)
  evidence["check_4_cases"] = recorder.cases
  print(f"      {len(recorder.cases)} cases through the command line against the gate's own server: every wrong byte refused, nothing half installed, no credential sent, nothing present overwritten")


# ================================================================================================================================================ check 5

def list_the_vendored_upstreams_that_a_circuit_includes_by_a_second_scan(project_root: Path, main_source_relative_path: str) -> List[str]:
  """The names under circuits/third_party/ that the circuit reaches. Each include line is resolved as a PATH (relative to the file that holds it, then to circuits/level_b, then to circuits);
  a path that lies under circuits/third_party/<name>/ names a vendored upstream whether or not the file is checked out; any other path that is a file is followed."""
  names: List[str] = []
  files_to_read = [main_source_relative_path]
  files_read = set()
  while files_to_read:
    relative_path = files_to_read.pop(0)
    if relative_path in files_read:
      continue
    files_read.add(relative_path)
    text = (project_root / relative_path).read_text(encoding="utf-8")
    for included_text in re.findall(r'^\s*include\s+"([^"]+)"\s*;', text, flags=re.M):
      candidates = [os.path.normpath(os.path.join(os.path.dirname(relative_path), included_text)), os.path.normpath(os.path.join("circuits/level_b", included_text)), os.path.normpath(os.path.join("circuits", included_text))]
      vendored = next((candidate for candidate in candidates if candidate.replace(os.sep, "/").startswith("circuits/third_party/")), None)
      if vendored is not None:
        name = vendored.replace(os.sep, "/").split("/")[2]
        if name not in names:
          names.append(name)
        continue
      followed = next((candidate.replace(os.sep, "/") for candidate in candidates if (project_root / candidate).is_file()), None)
      if followed is not None:
        files_to_read.append(followed)
  return names


def check_5_the_pages_or_raise(project_root: Path, evidence: Dict[str, Any]) -> None:
  upstream_sources = read_a_json_file(project_root / "circuits" / "third_party" / "MANIFEST.json")["sources"]
  sources_by_name = {source["vendored_directory_name"]: source for source in upstream_sources}
  patterns = compile_the_patterns_of_the_release_manifest(project_root)
  rows = []
  for directory_name, circuit_name, record, page in read_the_pages_and_records_of_the_eight_directories(project_root):
    where = f"parameters/{directory_name}/PROVENANCE.md"
    require(NAME_OF_THE_SENTENCE_THAT_THE_PAGES_OPEN_WITH in page, f"{where} does not say {NAME_OF_THE_SENTENCE_THAT_THE_PAGES_OPEN_WITH}")
    require("ONE local phase-2 contribution" in page, f"{where} does not say that the setup was ONE local phase-2 contribution")
    require("python tools/verify_circuit_parameters.py" in page, f"{where} does not name python tools/verify_circuit_parameters.py")
    require("must not be used to protect anything" in page, f"{where} does not say that the files must not be used to protect anything")
    any_file_is_left_out = False
    for file_name, recorded_size in sorted(record["installed_file_bytes"].items()):
      bullet_lines = [line for line in page.splitlines() if line.startswith(f"- `{file_name}`:")]
      require(len(bullet_lines) == 1, f"{where} has {len(bullet_lines)} lines that describe {file_name}, expected 1")
      require(f"{recorded_size} bytes" in bullet_lines[0], f"{where}: the line about {file_name} does not give its size, {recorded_size} bytes")
      is_left_out = recorded_size >= NUMBER_OF_BYTES_FROM_WHICH_A_PROVING_FILE_IS_LEFT_OUT_OF_THE_REPOSITORY
      any_file_is_left_out = any_file_is_left_out or is_left_out
      require((TEXT_THAT_A_PAGE_SAYS_ABOUT_A_FILE_THAT_THE_RELEASE_LEAVES_OUT in bullet_lines[0]) == is_left_out,
              f"{where}: the line about {file_name} ({recorded_size} bytes) {'does not say' if is_left_out else 'says'} that the file is {TEXT_THAT_A_PAGE_SAYS_ABOUT_A_FILE_THAT_THE_RELEASE_LEAVES_OUT}")
      if is_left_out:
        require("`make parameters`" in bullet_lines[0] and "parameter_files_record.json" in bullet_lines[0], f"{where}: the line about {file_name} does not say that `make parameters` fetches it and checks it against the record")
    require(("run `make parameters` first" in page) == any_file_is_left_out, f"{where}: the page {'does not tell' if any_file_is_left_out else 'tells'} the reader to run `make parameters` first, and {'a file is' if any_file_is_left_out else 'no file is'} left out")
    expected_upstreams = list_the_vendored_upstreams_that_a_circuit_includes_by_a_second_scan(project_root, str(record["main_source"]))
    for name in expected_upstreams:
      require(name in sources_by_name, f"{where}: the circuit includes the vendored upstream '{name}', which circuits/third_party/MANIFEST.json does not list")
    if expected_upstreams:
      require(HEADING_OF_THE_UPSTREAM_SECTION_OF_A_PAGE in page, f"{where} does not carry the section '{HEADING_OF_THE_UPSTREAM_SECTION_OF_A_PAGE}', but its circuit includes {expected_upstreams}")
    else:
      require(HEADING_OF_THE_UPSTREAM_SECTION_OF_A_PAGE not in page, f"{where} carries the section '{HEADING_OF_THE_UPSTREAM_SECTION_OF_A_PAGE}', but its circuit includes no vendored upstream")
    for name, source in sorted(sources_by_name.items()):
      page_names_it = f"- `{name}`" in page
      if name in expected_upstreams:
        require(page_names_it, f"{where} does not name the upstream circuit '{name}' that its circuit includes")
        for fact_name in ("upstream_repository_url", "upstream_commit", "licence_name_as_stated_by_the_repository"):
          require(str(source[fact_name]) in page, f"{where}: the notice for '{name}' does not give its {fact_name} ({source[fact_name]})")
        for nested in source["nested_repositories"]:
          for fact_name in ("upstream_repository_url", "upstream_commit", "licence_name_as_stated_by_the_repository"):
            require(str(nested[fact_name]) in page, f"{where}: the notice for '{name}' does not give the {fact_name} ({nested[fact_name]}) of its nested repository {nested['path_relative_to_the_checkout']}")
      else:
        require(not page_names_it and str(source["upstream_repository_url"]) not in page, f"{where} names the upstream circuit '{name}', which its circuit does not include")
    if project_root == PROJECT_ROOT and patterns is not None:
      import build_circuit_parameters as page_maker  # noqa: E402  (the master tree only)
      require(page == page_maker.render_provenance_text(record), f"{where} is not what tools/build_circuit_parameters.py writes for its record (regenerate it with --pages-only or rebuild; do not edit a page by hand)")
    rows.append({"directory": directory_name, "files_left_out_of_the_repository": any_file_is_left_out, "vendored_upstreams_named": expected_upstreams})
  evidence["check_5_pages"] = rows
  evidence["check_5_equal_to_the_maker"] = "checked" if (project_root == PROJECT_ROOT and patterns is not None) else "not checked: this checkout has no release manifest, which the maker needs"
  print(f"      {len(rows)} pages: the sentence, the verify command, the sizes, the left-out files, the upstream notices of exactly {sum(1 for row in rows if row['vendored_upstreams_named'])} circuits")


# ================================================================================================================================================ check 6

def check_6_the_sentences_or_raise(project_root: Path, evidence: Dict[str, Any]) -> None:
  readme_name, readme_text = read_the_text_of_the_readme_of_the_tree(project_root)
  squeezed_readme_text = re.sub(r"\s+", " ", readme_text)
  require(re.search(r"proving parameters[^.]*for development only", squeezed_readme_text) is not None, f"{readme_name} does not say that the proving parameters are for development only")
  require("single local setup contribution" in squeezed_readme_text, f"{readme_name} does not say that the parameters come from a single local setup contribution")
  require("not a public ceremony" in squeezed_readme_text, f"{readme_name} does not say that the setup was not a public ceremony")
  descriptions = {"pyproject.toml": None, "package.json": None}
  pyproject_text = (project_root / "pyproject.toml").read_text(encoding="utf-8")
  description_match = re.search(r'^description = "([^"]*)"', pyproject_text, flags=re.M)
  require(description_match is not None, "pyproject.toml has no description")
  descriptions["pyproject.toml"] = description_match.group(1)
  descriptions["package.json"] = str(read_a_json_file(project_root / "package.json").get("description", ""))
  for file_name, description in descriptions.items():
    require("development parameters" in description and "not independently reviewed" in description, f"the description in {file_name} does not say 'development parameters' and 'not independently reviewed': {description!r}")
  evidence["check_6_readme_file"] = readme_name
  print(f"      {readme_name} and the two package descriptions say development only, a single local contribution, not a public ceremony, not reviewed")


# ================================================================================================================================================ check 7

def read_the_version_of_the_python_package(project_root: Path) -> str:
  match = re.search(r'^__version__ = "([^"]+)"', (project_root / "python" / "airs_zero_knowledge_privacy_recipes" / "__init__.py").read_text(encoding="utf-8"), flags=re.M)
  require(match is not None, "python/airs_zero_knowledge_privacy_recipes/__init__.py has no __version__ line")
  return match.group(1)


def check_7_the_assets_or_raise(project_root: Path, evidence: Dict[str, Any]) -> None:
  content_by_asset_name: Dict[str, Tuple[int, str, str]] = {}
  for directory_name, circuit_name in list_the_parameter_directories_that_the_build_list_names(project_root):
    record = read_the_record_of_a_directory(project_root, directory_name)
    for file_name, recorded_hash in record["installed_files_sha256"].items():
      if not file_name.endswith(SUFFIXES_OF_THE_PROVING_FILES):
        continue
      content = (record["installed_file_bytes"][file_name], recorded_hash, directory_name)
      if file_name in content_by_asset_name:
        require(content_by_asset_name[file_name][:2] == content[:2], f"two records ({content_by_asset_name[file_name][2]} and {directory_name}) name the asset {file_name} with different content: one asset has one name")
      content_by_asset_name[file_name] = content
  require(len(content_by_asset_name) == NUMBER_OF_THE_PROVING_FILES_NAMED_BY_THE_RECORDS, f"the records name {len(content_by_asset_name)} distinct assets, the contract view expects {NUMBER_OF_THE_PROVING_FILES_NAMED_BY_THE_RECORDS}")
  package_version_of_npm = str(read_a_json_file(project_root / "package.json")["version"])
  package_version_of_python = read_the_version_of_the_python_package(project_root)
  require(package_version_of_npm == package_version_of_python, f"the npm package is version {package_version_of_npm} and the Python package is version {package_version_of_python}")
  tool_source = (project_root / RELATIVE_PATH_OF_THE_FETCH_TOOL).read_text(encoding="utf-8")
  address_match = re.search(r'^DEFAULT_BASE_URL_OF_THE_RELEASE_ASSETS = "([^"]+)"', tool_source, flags=re.M)
  require(address_match is not None, "the fetch tool does not state DEFAULT_BASE_URL_OF_THE_RELEASE_ASSETS")
  expected_address = f"{URL_OF_THE_REPOSITORY}/releases/download/v{package_version_of_npm}/"
  require(address_match.group(1) == expected_address, f"the fetch tool's default address is {address_match.group(1)}, the release of this repository under the tag of the package version is {expected_address}")
  makefile_text = (project_root / "Makefile").read_text(encoding="utf-8")
  for target_name, argument_that_it_must_pass in (("parameters", None), ("parameters-check", "--check"), ("proving-key-assets-for-upload", "--prepare-assets-directory")):
    match = re.search(rf"^{re.escape(target_name)}:.*\n((?:\t.*\n)+)", makefile_text, flags=re.M)
    require(match is not None, f"the Makefile has no target '{target_name}'")
    recipe_text = match.group(1)
    require("fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py" in recipe_text, f"the Makefile target '{target_name}' does not run the fetch tool")
    if argument_that_it_must_pass is not None:
      require(argument_that_it_must_pass in recipe_text, f"the Makefile target '{target_name}' does not pass {argument_that_it_must_pass}")
  evidence["check_7_assets"] = [{"name": name, "bytes": content[0], "sha256": content[1]} for name, content in sorted(content_by_asset_name.items())]
  evidence["check_7_total_bytes_of_the_assets"] = sum(content[0] for content in content_by_asset_name.values())
  evidence["check_7_default_address"] = address_match.group(1)
  print(f"      {len(content_by_asset_name)} assets ({evidence['check_7_total_bytes_of_the_assets']} bytes) with unique names; default address {address_match.group(1)}; version {package_version_of_npm} in both packages")


# ================================================================================================================================================ check 8

FILES_AND_DIRECTORIES_THAT_THE_CHECKS_READ_FROM_A_TREE = (
  "circuits/circuit_build_list.json", "circuits/third_party/MANIFEST.json", "tools/verify_circuit_parameters.py", RELATIVE_PATH_OF_THE_FETCH_TOOL,
  "Makefile", "package.json", "pyproject.toml", "python/airs_zero_knowledge_privacy_recipes/__init__.py")
NAMES_OF_THE_DAMAGES_THAT_NEED_THE_RELEASE_MANIFEST = frozenset({
  "a manifest that no longer leaves out the keys of R8", "a manifest that leaves a small key out", "a manifest that leaves out the verification keys",
  "a manifest that leaves the pages out", "a manifest that no longer leaves out powers-of-tau files",
  "a manifest that no longer includes the parameters", "a record that gives a key exactly the size that is left out", "a manifest that leaves out another file of a parameter directory"})


def make_a_small_copy_of_the_files_that_the_checks_read(source_root: Path, destination_root: Path) -> None:
  """Everything that checks 1, 2, 3, 5, 6 and 7 read, except the proving files of 10 MiB or more (the checks accept their absence, as they must in a release checkout). The release manifest is
  copied when the source tree has one (a checkout of the release repository has none)."""
  for relative_path in FILES_AND_DIRECTORIES_THAT_THE_CHECKS_READ_FROM_A_TREE + ((RELATIVE_PATH_OF_THE_RELEASE_MANIFEST,) if (source_root / RELATIVE_PATH_OF_THE_RELEASE_MANIFEST).is_file() else ()):
    destination = destination_root / relative_path
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source_root / relative_path, destination)
  readme_name, _text = read_the_text_of_the_readme_of_the_tree(source_root)
  shutil.copyfile(source_root / readme_name, destination_root / readme_name)
  for path in sorted((source_root / "circuits" / "level_b").glob("*.circom")):
    (destination_root / "circuits" / "level_b").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, destination_root / "circuits" / "level_b" / path.name)
  for directory_name, _circuit_name in list_the_parameter_directories_that_the_build_list_names(source_root):
    record = read_the_record_of_a_directory(source_root, directory_name)
    main_source = destination_root / str(record["main_source"])
    main_source.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source_root / str(record["main_source"]), main_source)
    destination_directory = destination_root / "parameters" / directory_name
    destination_directory.mkdir(parents=True, exist_ok=True)
    for path in sorted((source_root / "parameters" / directory_name).iterdir()):
      if path.is_file() and path.stat().st_size < NUMBER_OF_BYTES_FROM_WHICH_A_PROVING_FILE_IS_LEFT_OUT_OF_THE_REPOSITORY:
        shutil.copyfile(path, destination_directory / path.name)


def change_a_text_file(path: Path, old_text: str, new_text: str) -> None:
  text = path.read_text(encoding="utf-8")
  require(text.count(old_text) >= 1, f"the planted damage cannot be made: {old_text!r} is not in {path.name}")
  path.write_text(text.replace(old_text, new_text, 1), encoding="utf-8")


def change_a_json_file(path: Path, change: Callable[[Any], None]) -> None:
  document = read_a_json_file(path)
  change(document)
  path.write_text(json.dumps(document, indent=2), encoding="utf-8")


def flip_one_byte_of_a_file(path: Path) -> None:
  content = bytearray(path.read_bytes())
  content[len(content) // 2] ^= 1
  path.write_bytes(bytes(content))


R1_DIRECTORY = "parameters/r1-scoped-nickname-presentation"
R8_16_DIRECTORY = "parameters/r8-invisible-reputation-16-marks"
RSA_DIRECTORY = "parameters/r1-level-b-rsa-2048-hardware-key"
P256_DIRECTORY = "parameters/r1-level-b-p256-hardware-key"


def a_planted_damage_that_removes_the_section_of_the_upstream_notices(root: Path) -> None:
  page_path = root / RSA_DIRECTORY / "PROVENANCE.md"
  text = page_path.read_text(encoding="utf-8")
  start = text.index(HEADING_OF_THE_UPSTREAM_SECTION_OF_A_PAGE)
  end = text.index("## What is and is not established about phase 1")
  page_path.write_text(text[:start] + text[end:], encoding="utf-8")


def a_planted_damage_that_adds_an_upstream_notice_to_the_page_of_r1(root: Path) -> None:
  upstream_source = read_a_json_file(root / "circuits" / "third_party" / "MANIFEST.json")["sources"][0]
  page_path = root / R1_DIRECTORY / "PROVENANCE.md"
  page_path.write_text(page_path.read_text(encoding="utf-8") + f"\n- `{upstream_source['vendored_directory_name']}` ({upstream_source['upstream_repository_url']})\n", encoding="utf-8")


def a_planted_damage_that_changes_the_commit_in_the_notice_of_the_p256_page(root: Path) -> None:
  upstream_source = next(source for source in read_a_json_file(root / "circuits" / "third_party" / "MANIFEST.json")["sources"] if source["vendored_directory_name"] == "circom-ecdsa-p256")
  page_path = root / P256_DIRECTORY / "PROVENANCE.md"
  page_path.write_text(page_path.read_text(encoding="utf-8").replace(upstream_source["upstream_commit"], "0" * 40), encoding="utf-8")


def a_planted_damage_that_changes_the_size_of_the_proving_key_in_the_page_of_r1(root: Path) -> None:
  record = read_a_json_file(root / R1_DIRECTORY / "parameter_files_record.json")
  size_of_the_key = record["installed_file_bytes"][record["circuit_name"] + ".zkey"]
  change_a_text_file(root / R1_DIRECTORY / "PROVENANCE.md", f"{size_of_the_key} bytes", "1 bytes")


def a_planted_damage_that_removes_every_development_only_sentence_from_the_readme(root: Path) -> None:
  readme_path = root / read_the_text_of_the_readme_of_the_tree(root)[0]
  text = readme_path.read_text(encoding="utf-8")
  require(text.count("for development only") >= 2, "the planted damage expects the README to say 'for development only' more than once")
  readme_path.write_text(text.replace("for development only", "for use"), encoding="utf-8")  # every one: a README that says it twice must lose both


def a_planted_damage_that_gives_one_asset_name_two_contents(root: Path) -> None:
  """The record of R8 with 64 marks names the proving key of R8 with 16 marks, with another size and another hash."""
  path = root / "parameters" / "r8-invisible-reputation-64-marks" / "parameter_files_record.json"
  record = read_a_json_file(path)
  record_of_the_16_marks = read_a_json_file(root / R8_16_DIRECTORY / "parameter_files_record.json")
  name_in_the_16_marks_record = record_of_the_16_marks["circuit_name"] + ".zkey"
  name_in_this_record = record["circuit_name"] + ".zkey"
  record["installed_files_sha256"][name_in_the_16_marks_record] = record["installed_files_sha256"].pop(name_in_this_record)
  record["installed_file_bytes"][name_in_the_16_marks_record] = record["installed_file_bytes"].pop(name_in_this_record)
  path.write_text(json.dumps(record, indent=2), encoding="utf-8")


# The planted damages below were added after the first mutation meta-test of THIS gate's own decisions (the entry `c8_6_gate_oracles`, tools/mutation_definitions_of_gate_c8_6_oracles_and_negative_controls.py):
# a condition of a check that no control needed could be replaced by True and the gate still passed, so a tree that broke that condition would have been accepted. Each damage below breaks ONE such condition.

def change_the_record_of_r1(change: Callable[[Dict[str, Any]], None]) -> Callable[[Path], None]:
  """A planted damage that applies `change` to the record of R1 in a damaged copy of the tree."""
  return lambda root: change_a_json_file(root / R1_DIRECTORY / "parameter_files_record.json", change)


def a_planted_damage_that_removes_the_build_list_entry_of_r2(root: Path) -> None:
  change_a_json_file(root / "circuits" / "circuit_build_list.json",
                     lambda document: document["circuits"].remove(next(entry for entry in document["circuits"] if entry.get("parameters_directory") == "r2-list-membership-property-proof")))


def a_planted_damage_that_removes_the_main_source_of_the_circuit_of_r1(root: Path) -> None:
  record = read_a_json_file(root / R1_DIRECTORY / "parameter_files_record.json")
  (root / str(record["main_source"])).unlink()


def a_planted_damage_that_sets_the_size_of_the_small_proving_key_of_r1_to_the_limit(record: Dict[str, Any]) -> None:
  record["installed_file_bytes"][record["circuit_name"] + ".zkey"] = NUMBER_OF_BYTES_FROM_WHICH_A_PROVING_FILE_IS_LEFT_OUT_OF_THE_REPOSITORY


def a_planted_damage_that_sets_the_size_of_the_small_proving_key_of_r1_to_zero(record: Dict[str, Any]) -> None:
  record["installed_file_bytes"][record["circuit_name"] + ".zkey"] = 0


def a_planted_damage_that_removes_the_witness_calculator_from_the_record_of_r1(record: Dict[str, Any]) -> None:
  record["installed_files_sha256"].pop(record["circuit_name"] + ".wasm")
  record["installed_file_bytes"].pop(record["circuit_name"] + ".wasm")


def a_planted_damage_that_makes_the_manifest_leave_out_another_file_of_a_parameter_directory(root: Path) -> None:
  (root / R1_DIRECTORY / "notes_of_the_setup.txt").write_text("TEST DATA", encoding="utf-8")
  change_a_json_file(root / RELATIVE_PATH_OF_THE_RELEASE_MANIFEST, lambda manifest: manifest["exclude"].append("parameters/r1-scoped-*/notes_of_the_setup.txt"))


def a_planted_damage_that_removes_the_line_about_the_witness_calculator_from_the_page_of_r1(root: Path) -> None:
  record = read_a_json_file(root / R1_DIRECTORY / "parameter_files_record.json")
  change_a_text_file(root / R1_DIRECTORY / "PROVENANCE.md", f"- `{record['circuit_name']}.wasm`:", f"- `{record['circuit_name']}.wasm` -")


def a_planted_damage_that_removes_the_command_from_the_line_about_the_proving_key_in_the_page_of_r8(root: Path) -> None:
  record = read_a_json_file(root / R8_16_DIRECTORY / "parameter_files_record.json")
  page_path = root / R8_16_DIRECTORY / "PROVENANCE.md"
  lines = page_path.read_text(encoding="utf-8").split("\n")
  index_of_the_line = next(index for index, line in enumerate(lines) if line.startswith(f"- `{record['circuit_name']}.zkey`:"))
  require("`make parameters`" in lines[index_of_the_line], "the planted damage expects the line about the proving key of R8 to name `make parameters`")
  lines[index_of_the_line] = lines[index_of_the_line].replace("`make parameters`", "a command")
  page_path.write_text("\n".join(lines), encoding="utf-8")


def a_planted_damage_that_removes_the_upstream_of_the_p256_circuit_from_the_manifest_of_the_vendored_circuits(root: Path) -> None:
  change_a_json_file(root / "circuits" / "third_party" / "MANIFEST.json",
                     lambda manifest: manifest["sources"].pop(next(index for index, source in enumerate(manifest["sources"]) if source["vendored_directory_name"] == "circom-ecdsa-p256")))


def a_planted_damage_that_adds_the_section_of_the_upstream_notices_to_the_page_of_r1(root: Path) -> None:
  page_path = root / R1_DIRECTORY / "PROVENANCE.md"
  page_path.write_text(page_path.read_text(encoding="utf-8") + f"\n{HEADING_OF_THE_UPSTREAM_SECTION_OF_A_PAGE}\n", encoding="utf-8")


def a_planted_damage_that_changes_the_commit_of_the_nested_repository_in_the_notice_of_the_p256_page(root: Path) -> None:
  upstream_source = next(source for source in read_a_json_file(root / "circuits" / "third_party" / "MANIFEST.json")["sources"] if source["vendored_directory_name"] == "circom-ecdsa-p256")
  page_path = root / P256_DIRECTORY / "PROVENANCE.md"
  page_path.write_text(page_path.read_text(encoding="utf-8").replace(upstream_source["nested_repositories"][0]["upstream_commit"], "0" * 40), encoding="utf-8")


PLANTED_DAMAGE_TO_THE_VIEW: List[Tuple[str, str, Callable[[Path], None], Callable[[Path, Dict[str, Any]], None], str]] = [
  # (name of the damage, number of the check that must refuse it, the damage, the check function, a fragment of the refusal)
  ("a page removed", "1", lambda root: (root / R1_DIRECTORY / "PROVENANCE.md").unlink(), check_1_the_eight_directories_or_raise, "PROVENANCE.md does not exist"),
  ("a directory that the build list does not name", "1", lambda root: (root / "parameters" / "r99-another-circuit").mkdir(), check_1_the_eight_directories_or_raise, "the directories under parameters/ are"),
  ("a setup that no longer says it is not a ceremony", "1", lambda root: change_a_json_file(root / R1_DIRECTORY / "parameter_files_record.json", lambda record: record.update({"setup_kind": "a public ceremony"})), check_1_the_eight_directories_or_raise, "does not call the setup"),
  ("a verification key with another number of public signals", "1", lambda root: change_a_json_file(root / R1_DIRECTORY / "verification_key.json", lambda key: key.update({"nPublic": key["nPublic"] + 1})), check_1_the_eight_directories_or_raise, "public signals"),
  ("a record that names another circuit", "1", lambda root: change_a_json_file(root / R1_DIRECTORY / "parameter_files_record.json", lambda record: record.update({"circuit_name": "another_circuit"})), check_1_the_eight_directories_or_raise, "the record names the circuit"),
  ("a hash in a record that is not the file", "2", lambda root: change_a_json_file(root / R1_DIRECTORY / "parameter_files_record.json", lambda record: record["installed_files_sha256"].update({"verification_key.json": "0" * 64})), check_2_the_records_equal_the_files_or_raise, "does not equal the record"),
  ("a proving key with one flipped byte", "2", lambda root: flip_one_byte_of_a_file(next((root / R1_DIRECTORY).glob("*.zkey"))), check_2_the_records_equal_the_files_or_raise, "does not equal the record"),
  ("a proving key with one byte too few", "2", lambda root: next((root / R1_DIRECTORY).glob("*.zkey")).write_bytes(next((root / R1_DIRECTORY).glob("*.zkey")).read_bytes()[:-1]), check_2_the_records_equal_the_files_or_raise, "the record says"),
  ("a verification key that is absent", "2", lambda root: (root / R1_DIRECTORY / "verification_key.json").unlink(), check_2_the_records_equal_the_files_or_raise, "only a proving file"),
  ("a half-downloaded file left behind", "2", lambda root: (root / R1_DIRECTORY / "circuit.zkey.part").write_bytes(b"TEST DATA"), check_2_the_records_equal_the_files_or_raise, "a half-downloaded file"),
  ("a small proving key that is not in the tree", "3", lambda root: next((root / R1_DIRECTORY).glob("*.zkey")).unlink(), check_3_the_rule_that_decides_what_a_checkout_carries_or_raise, "every checkout carries it"),
  ("a manifest that no longer leaves out the keys of R8", "3", lambda root: change_a_json_file(root / RELATIVE_PATH_OF_THE_RELEASE_MANIFEST, lambda manifest: manifest["exclude"].remove("parameters/r8-*/*.zkey")), check_3_the_rule_that_decides_what_a_checkout_carries_or_raise, "left out and fetched"),
  ("a manifest that leaves a small key out", "3", lambda root: change_a_json_file(root / RELATIVE_PATH_OF_THE_RELEASE_MANIFEST, lambda manifest: manifest["exclude"].append("parameters/r1-scoped-*/*.zkey")), check_3_the_rule_that_decides_what_a_checkout_carries_or_raise, "the rule says carried"),
  ("a manifest that leaves out the verification keys", "3", lambda root: change_a_json_file(root / RELATIVE_PATH_OF_THE_RELEASE_MANIFEST, lambda manifest: manifest["exclude"].append("parameters/**/verification_key.json")), check_3_the_rule_that_decides_what_a_checkout_carries_or_raise, "must always be carried"),
  ("a manifest that leaves the pages out", "3", lambda root: change_a_json_file(root / RELATIVE_PATH_OF_THE_RELEASE_MANIFEST, lambda manifest: manifest["exclude"].append("parameters/r2-*/PROVENANCE.md")), check_3_the_rule_that_decides_what_a_checkout_carries_or_raise, "must always be carried"),
  ("a manifest that no longer leaves out powers-of-tau files", "3", lambda root: change_a_json_file(root / RELATIVE_PATH_OF_THE_RELEASE_MANIFEST, lambda manifest: manifest["exclude"].remove("**/*.ptau")), check_3_the_rule_that_decides_what_a_checkout_carries_or_raise, "powers-of-tau"),
  ("a page that lost its first sentence", "5", lambda root: change_a_text_file(root / R1_DIRECTORY / "PROVENANCE.md", NAME_OF_THE_SENTENCE_THAT_THE_PAGES_OPEN_WITH, "**Development parameters.**"), check_5_the_pages_or_raise, "does not say **DEVELOPMENT ONLY"),
  ("a page that does not name the verify tool", "5", lambda root: change_a_text_file(root / R1_DIRECTORY / "PROVENANCE.md", "python tools/verify_circuit_parameters.py", "python tools/another_tool.py"), check_5_the_pages_or_raise, "does not name python tools/verify_circuit_parameters.py"),
  ("a page with a wrong size", "5", a_planted_damage_that_changes_the_size_of_the_proving_key_in_the_page_of_r1, check_5_the_pages_or_raise, "does not give its size"),
  ("a page of a left-out key that does not say where to get it", "5", lambda root: change_a_text_file(root / R8_16_DIRECTORY / "PROVENANCE.md", TEXT_THAT_A_PAGE_SAYS_ABOUT_A_FILE_THAT_THE_RELEASE_LEAVES_OUT, "kept"), check_5_the_pages_or_raise, "does not say that the file is"),
  ("a page that tells the reader to fetch what is carried", "5", lambda root: change_a_text_file(root / R1_DIRECTORY / "PROVENANCE.md", "## How to check them\n", "## How to check them\nIn a checkout of the repository, run `make parameters` first: it fetches things.\n\n"), check_5_the_pages_or_raise, "tells the reader to run `make parameters` first"),
  ("the upstream notices of Level B removed", "5", a_planted_damage_that_removes_the_section_of_the_upstream_notices, check_5_the_pages_or_raise, "does not carry the section"),
  ("an upstream notice on a circuit that includes none", "5", a_planted_damage_that_adds_an_upstream_notice_to_the_page_of_r1, check_5_the_pages_or_raise, "names the upstream circuit"),
  ("a wrong commit in an upstream notice", "5", a_planted_damage_that_changes_the_commit_in_the_notice_of_the_p256_page, check_5_the_pages_or_raise, "does not give its upstream_commit"),
  ("a README that no longer says it is not a public ceremony", "6", lambda root: change_a_text_file(root / read_the_text_of_the_readme_of_the_tree(root)[0], "not a public ceremony", "a ceremony"), check_6_the_sentences_or_raise, "not a public ceremony"),
  ("a README that no longer says development only", "6", a_planted_damage_that_removes_every_development_only_sentence_from_the_readme, check_6_the_sentences_or_raise, "for development only"),
  ("a package description that lost the warning", "6", lambda root: change_a_json_file(root / "package.json", lambda manifest: manifest.update({"description": "Reference implementations."})), check_6_the_sentences_or_raise, "development parameters"),
  ("a version that differs between the two packages", "7", lambda root: change_a_json_file(root / "package.json", lambda manifest: manifest.update({"version": "9.9.9"})), check_7_the_assets_or_raise, "the npm package is version"),
  ("a default address under another tag", "7", lambda root: change_a_text_file(root / RELATIVE_PATH_OF_THE_FETCH_TOOL, "/releases/download/v", "/releases/download/vX"), check_7_the_assets_or_raise, "default address"),
  ("a Makefile without the target that fetches", "7", lambda root: change_a_text_file(root / "Makefile", "\nparameters:", "\nparameters-gone:"), check_7_the_assets_or_raise, "no target 'parameters'"),
  ("a Makefile target that does not run the fetch tool", "7", lambda root: change_a_text_file(root / "Makefile", "parameters-check:", "parameters-check: ## the tool is no longer called\n\t@echo nothing\nparameters-check-old:"), check_7_the_assets_or_raise, "does not run the fetch tool"),
  ("two records that give one asset two contents", "7", a_planted_damage_that_gives_one_asset_name_two_contents, check_7_the_assets_or_raise, "name the asset"),
  # ---- added after the first mutation meta-test of the decisions of this gate (see the note above `change_the_record_of_r1`): one row for each condition that no row above needed
  ("a page removed, seen by check 5", "5", lambda root: (root / R1_DIRECTORY / "PROVENANCE.md").unlink(), check_5_the_pages_or_raise, "PROVENANCE.md does not exist"),
  ("a build list that lacks a circuit", "1", a_planted_damage_that_removes_the_build_list_entry_of_r2, check_1_the_eight_directories_or_raise, "the build list names the parameter directories"),
  ("a tree without the verify tool", "1", lambda root: (root / "tools" / "verify_circuit_parameters.py").unlink(), check_1_the_eight_directories_or_raise, "which every provenance page names"),
  ("a record of another format", "1", change_the_record_of_r1(lambda record: record.update({"record_format": "another-format"})), check_1_the_eight_directories_or_raise, "the record's format is"),
  ("a record that names another directory", "1", change_the_record_of_r1(lambda record: record.update({"parameters_directory": "r99-another-circuit"})), check_1_the_eight_directories_or_raise, "the record names the directory"),
  ("a record that hashes another set of files", "1", change_the_record_of_r1(lambda record: record["installed_files_sha256"].pop("verification_key.json")), check_1_the_eight_directories_or_raise, "the record's hashes name"),
  ("a record that gives the size of another set of files", "1", change_the_record_of_r1(lambda record: record["installed_file_bytes"].update({"verification_key.json": 2})), check_1_the_eight_directories_or_raise, "the record's sizes name"),
  ("a hash in upper case", "1", change_the_record_of_r1(lambda record: record["installed_files_sha256"].update({"verification_key.json": "A" * 64})), check_1_the_eight_directories_or_raise, "is not 64 lower-case hexadecimal digits"),
  ("a size of zero", "1", change_the_record_of_r1(a_planted_damage_that_sets_the_size_of_the_small_proving_key_of_r1_to_zero), check_1_the_eight_directories_or_raise, "is not a positive integer"),
  ("a main source that is not in the tree", "1", a_planted_damage_that_removes_the_main_source_of_the_circuit_of_r1, check_1_the_eight_directories_or_raise, "the main source"),
  ("a verification key of another protocol", "1", lambda root: change_a_json_file(root / R1_DIRECTORY / "verification_key.json", lambda key: key.update({"protocol": "plonk"})), check_1_the_eight_directories_or_raise, "is not a Groth16 key on bn128"),
  ("a record that names one proving file less", "2", change_the_record_of_r1(a_planted_damage_that_removes_the_witness_calculator_from_the_record_of_r1), check_2_the_records_equal_the_files_or_raise, "the records name 15 proving files"),
  ("a manifest that no longer includes the parameters", "3", lambda root: change_a_json_file(root / RELATIVE_PATH_OF_THE_RELEASE_MANIFEST, lambda manifest: manifest["include"].remove("parameters/**")), check_3_the_rule_that_decides_what_a_checkout_carries_or_raise, "must always be carried"),
  ("a record that gives a key exactly the size that is left out", "3", change_the_record_of_r1(a_planted_damage_that_sets_the_size_of_the_small_proving_key_of_r1_to_the_limit), check_3_the_rule_that_decides_what_a_checkout_carries_or_raise, "left out and fetched, but the release manifest carries"),
  ("a manifest that leaves out another file of a parameter directory", "3", a_planted_damage_that_makes_the_manifest_leave_out_another_file_of_a_parameter_directory, check_3_the_rule_that_decides_what_a_checkout_carries_or_raise, "the release manifest leaves out files of parameters/"),
  ("a page that does not say one contribution", "5", lambda root: change_a_text_file(root / R1_DIRECTORY / "PROVENANCE.md", "ONE local phase-2 contribution", "a contribution"), check_5_the_pages_or_raise, "does not say that the setup was ONE local phase-2 contribution"),
  ("a page that does not warn against use", "5", lambda root: change_a_text_file(root / R1_DIRECTORY / "PROVENANCE.md", "must not be used to protect anything", "may be used"), check_5_the_pages_or_raise, "does not say that the files must not be used to protect anything"),
  ("a page without the line about a file", "5", a_planted_damage_that_removes_the_line_about_the_witness_calculator_from_the_page_of_r1, check_5_the_pages_or_raise, "lines that describe"),
  ("a line about a left-out key that does not name the command", "5", a_planted_damage_that_removes_the_command_from_the_line_about_the_proving_key_in_the_page_of_r8, check_5_the_pages_or_raise, "does not say that `make parameters` fetches it"),
  ("a page of a left-out key that does not tell the reader to fetch first", "5", lambda root: change_a_text_file(root / R8_16_DIRECTORY / "PROVENANCE.md", "run `make parameters` first", "run the command first"), check_5_the_pages_or_raise, "does not tell the reader to run `make parameters` first"),
  ("an upstream that the manifest of the vendored circuits does not list", "5", a_planted_damage_that_removes_the_upstream_of_the_p256_circuit_from_the_manifest_of_the_vendored_circuits, check_5_the_pages_or_raise, "does not list"),
  ("the section of the upstream notices on a page that has no upstream", "5", a_planted_damage_that_adds_the_section_of_the_upstream_notices_to_the_page_of_r1, check_5_the_pages_or_raise, "carries the section"),
  ("a notice that does not name its upstream", "5", lambda root: change_a_text_file(root / P256_DIRECTORY / "PROVENANCE.md", "- `circom-ecdsa-p256` (", "- circom-ecdsa-p256 ("), check_5_the_pages_or_raise, "does not name the upstream circuit"),
  ("a wrong commit of a nested repository in a notice", "5", a_planted_damage_that_changes_the_commit_of_the_nested_repository_in_the_notice_of_the_p256_page, check_5_the_pages_or_raise, "of its nested repository"),
  ("a README that no longer says a single setup contribution", "6", lambda root: change_a_text_file(root / read_the_text_of_the_readme_of_the_tree(root)[0], "single local setup contribution", "setup"), check_6_the_sentences_or_raise, "single local setup contribution"),
  ("a package description that lost the review warning", "6", lambda root: change_a_json_file(root / "package.json", lambda manifest: manifest.update({"description": "Reference implementations with development parameters."})), check_6_the_sentences_or_raise, "not independently reviewed"),
  ("a package description that lost the parameters warning", "6", lambda root: change_a_json_file(root / "package.json", lambda manifest: manifest.update({"description": "Reference implementations, not independently reviewed."})), check_6_the_sentences_or_raise, "development parameters"),
  ("a record that names one proving file less, seen by check 7", "7", change_the_record_of_r1(a_planted_damage_that_removes_the_witness_calculator_from_the_record_of_r1), check_7_the_assets_or_raise, "distinct assets"),
  ("a Makefile target that checks without --check", "7", lambda root: change_a_text_file(root / "Makefile", "release_assets.py --check ", "release_assets.py "), check_7_the_assets_or_raise, "does not pass --check"),
  ("a Makefile target for the upload without its argument", "7", lambda root: change_a_text_file(root / "Makefile", "release_assets.py --prepare-assets-directory ", "release_assets.py "), check_7_the_assets_or_raise, "does not pass --prepare-assets-directory"),
]


def check_8_negative_controls_or_raise(project_root: Path, evidence: Dict[str, Any]) -> None:
  temporary_directory = Path(tempfile.mkdtemp(prefix="airs_zkpr_c8_6_damage_"))
  try:
    pristine_root = temporary_directory / "pristine"
    make_a_small_copy_of_the_files_that_the_checks_read(project_root, pristine_root)
    all_checks_that_read_a_tree = (check_1_the_eight_directories_or_raise, check_2_the_records_equal_the_files_or_raise, check_3_the_rule_that_decides_what_a_checkout_carries_or_raise,
                                   check_5_the_pages_or_raise, check_6_the_sentences_or_raise, check_7_the_assets_or_raise)
    for check_function in all_checks_that_read_a_tree:  # the small copy itself passes, so a refusal below is the damage's, not the copy's
      check_function(pristine_root, {})
    refusals = []
    damages_not_made = []
    the_tree_has_a_release_manifest = (project_root / RELATIVE_PATH_OF_THE_RELEASE_MANIFEST).is_file()
    for index, (damage_name, number_of_the_check, damage, check_function, fragment_of_the_refusal) in enumerate(PLANTED_DAMAGE_TO_THE_VIEW):
      if damage_name in NAMES_OF_THE_DAMAGES_THAT_NEED_THE_RELEASE_MANIFEST and not the_tree_has_a_release_manifest:
        damages_not_made.append(damage_name)  # a checkout of the release repository has no manifest to damage; check 3's manifest part does not run there either
        continue
      damaged_root = temporary_directory / f"damaged_{index}"
      shutil.copytree(pristine_root, damaged_root)
      damage(damaged_root)
      try:
        check_function(damaged_root, {})
      except AssertionError as refusal:
        require(fragment_of_the_refusal in str(refusal), f"the damage '{damage_name}' was refused, but not for the reason named ({fragment_of_the_refusal!r}): {refusal}")
        refusals.append({"damage": damage_name, "refused_by_check": number_of_the_check, "reason_starts": str(refusal)[:140]})
      else:
        raise AssertionError(f"the damage '{damage_name}' was NOT refused by check {number_of_the_check}")
      shutil.rmtree(damaged_root)
    evidence["check_8_planted_damage_refused"] = refusals
    evidence["check_8_damages_not_made_because_this_checkout_has_no_release_manifest"] = damages_not_made
    print(f"      {len(refusals)} planted damages refused, each by the check named, and the small copy of the real files passes checks 1, 2, 3, 5, 6 and 7"
          + (f" ({len(damages_not_made)} damages to the release manifest were not made: this checkout has none)" if damages_not_made else ""))
  finally:
    shutil.rmtree(temporary_directory, ignore_errors=True)


# ================================================================================================================================================ the list of the checks

def make_a_check_that_reads_the_real_tree(number: int, label: str, check_function: Callable[[Path, Dict[str, Any]], None]) -> Callable[[Dict[str, Any]], None]:
  def run_one_check(evidence: Dict[str, Any]) -> None:
    print(f"[{number}/8] {label} ...")
    check_function(PROJECT_ROOT, evidence)
    print("      PASS")
  run_one_check.__name__ = "run_check_" + str(number)
  return run_one_check


NUMBER_OF_CHECKS = 8
CHECKS = [
  ("the eight directories", make_a_check_that_reads_the_real_tree(1, "the eight parameter directories: pages, records, verification keys", check_1_the_eight_directories_or_raise)),
  ("the records equal the files", make_a_check_that_reads_the_real_tree(2, "every file that is present equals its record; every absent file is a proving file", check_2_the_records_equal_the_files_or_raise)),
  ("the rule of what a checkout carries", make_a_check_that_reads_the_real_tree(3, "the size rule, the records and the release manifest agree on what is carried and what is fetched", check_3_the_rule_that_decides_what_a_checkout_carries_or_raise)),
  ("the fetch tool", make_a_check_that_reads_the_real_tree(4, "the fetch tool through its command line against a server of this gate", check_4_the_fetch_tool_through_its_command_line_or_raise)),
  ("the pages", make_a_check_that_reads_the_real_tree(5, "the provenance pages: the sentence, the sizes, the left-out files, the upstream notices", check_5_the_pages_or_raise)),
  ("the sentences", make_a_check_that_reads_the_real_tree(6, "the README and the package descriptions say what the pages say", check_6_the_sentences_or_raise)),
  ("the assets", make_a_check_that_reads_the_real_tree(7, "the names and the address of the release assets, the version, the Makefile targets", check_7_the_assets_or_raise)),
  ("negative controls", make_a_check_that_reads_the_real_tree(8, "planted damage to the view is refused by the check named", check_8_negative_controls_or_raise))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def main() -> None:
  started_at = time.monotonic()
  print("=== Phase 8 gate C8.6: THE PARAMETERS AND THEIR PROVENANCE, AS A CONTRACT VIEW ===")
  evidence: Dict[str, Any] = {"written_by_gate": Path(__file__).name}
  for _description, check in CHECKS:
    check(evidence)
  evidence["gate_seconds"] = round(time.monotonic() - started_at, 1)
  toolchain.write_evidence_json("phase_c8_6_parameter_provenance_view", evidence)
  print()
  print(f"=== ALL PHASE 8 PARAMETER PROVENANCE VIEW (C8.6) CHECKS PASS === ({evidence['gate_seconds']} s)")


if __name__ == "__main__":
  main()
