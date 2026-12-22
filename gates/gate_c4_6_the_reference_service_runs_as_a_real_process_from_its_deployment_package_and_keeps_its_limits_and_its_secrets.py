"""Phase 4 gate C4.6: the reference service (a SANDBOX for rep-u-tation.com, decision F48) as a REAL PROCESS, started from the deployment package that tools/build_reference_service_package_for_
rep_u_tation_com.py builds, under the interpreter of the server (Python 3.9, no py_ecc), from a directory in which the development tree is not on the path.
The interpreter: the one that AIRS_ZKPR_SERVICE_PYTHON names, else /usr/bin/python3.9 when that is like the server's, else one that this gate makes under build/ from a Python 3.9 on the path
(a virtual environment with the package cryptography alone, which needs the network the first time; DECISIONS F78). A computer with none of the three fails the gate with what to do.

The component under test is the running service. The gate acts as the people who will use it: a developer with the library's own HTTP clients (`ListPublisherHttpClient`, `MarkPublisherHttpClient`)
and plain HTTP for what the library has no client for (the issuer key registration), and as an operator (data directory, signals, restart). Nothing here reaches into the service's code or
files except to LOOK (permissions, the seeds, to find what must never leave).

  1. THE SERVICE STARTS AND DESCRIBES ITSELF: GATED -- a real process under Python 3.9 (without py_ecc) from an empty data directory; the line LISTENING; the 128 demonstration agents (recomputed
     here from the published phrase) are the first 128 entries of the published list, whose signed root verifies under the pinned key and equals the root recomputed from the list; the public keys
     in the service description are the keys of the seeds in the data directory; owner-only modes (0700 directory, 0600 files), also when the directory pre-existed with laxer modes; the
     seeds appear nowhere in what the service printed.
  2. ENROLLMENT: GATED -- a test agent enrolls with a sandbox token minted by the library's SandboxRegistrar (key derived from the PUBLISHED phrase, checked against the published key); the
     root that comes back verifies and covers the list; and each refusal arrives with its status and reason code (a second identity for the same commitment, the same identity twice, the tier
     "declared", a token signed by another key, a token for another audience, an unknown list, a malformed and a zero commitment, a request without a signature, a replay of an accepted request).
  3. ISSUER KEYS AND MARKS: GATED -- first come first served registration of an issuer's key (201, 200, 409, 400 for each kind of malformed input, 411, 413, 415, 405); marks and a withdrawal through
     the library's client; refusals of the Mark Publisher (unregistered issuer, quota, weight, expiry, scope of another origin, a second mark for a ticket).
  4. RESTART: GATED -- SIGTERM ends the process with exit status 0 and STOPPED; started again on the same data directory it enrolls nobody again, has the same keys, the same lists and log, the
     same issuer keys and marks.
  5. LIMITS: GATED -- a second instance with small limits answers 429 (with Retry-After) for the reads and for the writes of one address and not for another, ignores a malformed X-Real-IP,
     answers 409 sandbox_is_full at the entry cap, answers 503 while its slots are held by two stalled requests and recovers when they end; the health path is not counted.
  6. THE PIECES ALONE: GATED -- the counter (window, refusals not counted, bounded memory), the address rules, the bound, the sandbox issuer directory (capacity, malformed keys) and the
     composite application (routing, the 500 path that hides the message and frees the slot, preflight, health exempt) with stub applications around it.
  7. THE NGINX FILE IN A REAL NGINX: GATED -- the file that the builder wrote for the server (nginx/airs-zkpr.conf), loaded into a real nginx (an unprivileged process on a free port, with the
     built site as its document root) in front of a real service: the landing page (a static file of the site) is served and an unknown path below /airs-zkpr/ gets nginx's own 404; both prefixes of
     the API reach the service for the library's own clients (an agent enrolls with a signed request, an issuer key is registered, a mark is posted); the answers carry the HSTS header; a request body
     over the limit is refused by nginx itself (an HTML page, not the service's JSON); and a client that writes its own X-Real-IP header gets no allowance of its own.
  8. NOTHING THAT MUST STAY SECRET LEAVES: GATED -- across every exchange this gate had with the services, their standard output and error output, the logs of the nginx and every file of the data
     directories: no signing seed, no access token, no agent secret and no issuer private key; the scanner finds each kind when it is planted.
  9. THE FILES FOR THE SERVER: GATED -- the package that the builder writes is a faithful copy of the source files with a correct manifest; the nginx blocks cover every path that the service
     answers (taken from the service's own constants) and neither /airs-zkpr/ nor its landing page, and pass only X-Real-IP (set from the address of the connection) to the port that the system service
     listens on, with a body limit; the command line of the system service is accepted by the service's own argument parser, keeps the data directory outside the site directory (a deployment replaces
     everything inside it) and names paths that exist in the package; the builder refuses a symbolic link and a token-like text.
Also in check 1: the public values of version 1 of the sandbox (the Registrar's key, the SHA-256 of both published phrases) are FROZEN in this gate: a change is a new version of the sandbox.

Runtime: about 3 to 4 minutes (the first start enrolls 128 agents: about 20 s on this shared machine).
"""
from __future__ import annotations

import atexit
import contextlib
import datetime
import hashlib
import http.client
import io
import json
import os
import shlex
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
os.environ["no_proxy"] = "127.0.0.1,localhost"
import build_reference_service_package_for_rep_u_tation_com as package_builder  # noqa: E402
import dev_toolchain as toolchain  # noqa: E402
import publisher_test_support as registrar_simulator  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent.per_list_secret_vault import generate_fresh_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients.list_publisher_http_client import (HttpResponse, HttpTransport, ListPublisherHttpClient,  # noqa: E402
                                                                                    ListPublisherRefusedRequest, UrllibHttpTransport)
from airs_zero_knowledge_privacy_recipes.clients.mark_publisher_http_client import MarkPublisherHttpClient, MarkPublisherRefusedRequest  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_interaction_ticket, compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.mark_signatures_and_issuer_key_directories import (generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk,  # noqa: E402
                                                                                                 sign_reputation_mark_of_one_visit_as_a_json_object,
                                                                                                 sign_withdrawal_of_one_mark_as_a_json_object)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (build_scope_string_from_origin_and_period_text,  # noqa: E402
                                                                                         convert_text_to_field_element_by_purpose, encode_field_element_as_wire_text,
                                                                                         generate_fresh_random_challenge_field_element)
from airs_zero_knowledge_privacy_recipes.core.published_list_files import parse_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.reputation_marks_and_published_marks_lists import (parse_one_reputation_mark_from_a_json_value_strictly,  # noqa: E402
                                                                                                 parse_published_marks_list_text)
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import derive_public_key_hexadecimal_from_signing_seed_hexadecimal  # noqa: E402
from airs_zero_knowledge_privacy_recipes.reference_service import run_the_reference_service as runner_module  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher import list_publisher_wsgi_application, mark_publisher_wsgi_application  # noqa: E402
from airs_zero_knowledge_privacy_recipes.reference_service import reference_service_wsgi_application as service_application_module  # noqa: E402
from airs_zero_knowledge_privacy_recipes.reference_service.reference_service_wsgi_application import ReferenceServiceWsgiApplication  # noqa: E402
from airs_zero_knowledge_privacy_recipes.reference_service.request_limits_for_a_public_sandbox import (BoundOnRequestsBeingHandledAtTheSameMoment,  # noqa: E402
                                                                                                      SlidingWindowCounterOfRequestsPerClientAddress,
                                                                                                      find_the_client_address_of_a_request)
from airs_zero_knowledge_privacy_recipes.reference_service.sandbox_issuer_key_directory_in_sqlite import (SandboxIssuerKeyDirectoryInSqlite,  # noqa: E402
                                                                                                         SandboxIssuerRegistrationRefused)
from airs_zero_knowledge_privacy_recipes.reference_service.sandbox_registrar_with_a_published_signing_key import SandboxAgentIdentity, SandboxRegistrar  # noqa: E402

NUMBER_OF_CHECKS = 9
INTERPRETER_OF_THE_SERVER = os.environ.get("AIRS_ZKPR_SERVICE_PYTHON", "/usr/bin/python3.9")
SECONDS_AFTER_WHICH_A_SERVICE_THAT_HAS_NOT_SAID_LISTENING_IS_CALLED_HUNG = 600
SECONDS_AFTER_WHICH_A_SERVICE_THAT_WAS_ASKED_TO_STOP_IS_CALLED_HUNG = 30
NUMBER_OF_DEMONSTRATION_AGENTS_OF_A_DEFAULT_START = 128
NAME_OF_THE_AGENTS_LIST = "airs-zkpr-sandbox-agents"
NAME_OF_THE_SMALL_BAD_MARKS_LIST = "airs-zkpr-sandbox-bad-marks-16"
NAME_OF_THE_LARGE_BAD_MARKS_LIST = "airs-zkpr-sandbox-bad-marks-64"
TREE_DEPTH_OF_THE_AGENTS_LIST = 20
QUOTA_OF_ACTIVE_MARKS_PER_ISSUER_ON_THE_SMALL_LIST = 4
MAXIMUM_WEIGHT_OF_A_MARK_ON_THE_SANDBOX_LISTS = 10
ISSUER_ORIGIN_OF_THE_GATE_SHOP_A = "https://shop-a.c4-6.example"
ISSUER_ORIGIN_OF_THE_GATE_SHOP_B = "https://shop-b.c4-6.example"
ISSUER_ORIGIN_OF_THE_GATE_SHOP_THAT_NEVER_REGISTERS = "https://shop-never.c4-6.example"
PERIOD_TEXT_OF_THE_GATE_MARKS = "2026-12"
PHRASE_WORDS_THAT_THE_DESCRIPTION_OF_THE_DEMONSTRATION_AGENTS_MUST_STATE = "SHA-256 of this phrase, a vertical bar and K in decimal, reduced into 1 .. L-1"
# The public values of version 1 of the sandbox, frozen (see check 1 for why). They are public on purpose: the phrases derive public keys and public secrets.
FROZEN_X_OF_THE_PUBLIC_KEY_OF_THE_SANDBOX_REGISTRAR = "uTNr9_dM1LSE2cR86LJYkfT8JY_S4szBrUtblpTMjYE"
FROZEN_Y_OF_THE_PUBLIC_KEY_OF_THE_SANDBOX_REGISTRAR = "PoKklVcSVwgHNdQhrs-UKa8MGgXIqV3O2yY_chs4GRI"
FROZEN_KEY_IDENTIFIER_OF_THE_SANDBOX_REGISTRAR = "sandbox-registrar-published-key-1"
FROZEN_SHA256_OF_THE_PHRASE_OF_THE_SANDBOX_REGISTRAR = "f2be94ccc0f04ca7a641c49b34baa29d08eb4d7e3b1a0ee635d6d47b81ca5e53"
FROZEN_SHA256_OF_THE_PHRASE_OF_THE_DEMONSTRATION_AGENTS = "ebe278eefa878ad4a20b1c6b0be3ab0fdecc09b8d7122ce8cba689a5fff4db40"
FILE_NAMES_THAT_A_DATA_DIRECTORY_MAY_HOLD = ("list_publisher.key", "list_publisher.sqlite", "mark_publisher.key", "mark_publisher.sqlite", "sandbox_issuers.sqlite")
SUFFIXES_OF_THE_FILES_THAT_SQLITE_ADDS_TEMPORARILY = ("-journal", "-wal", "-shm")


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


def require_equal(description_of_what_is_compared, found_value, expected_value):
  if found_value != expected_value:
    raise AssertionError(f"{description_of_what_is_compared}: found {found_value!r}, expected {expected_value!r}")


# ==========================================================================================================================================================================
# The interpreter of the server (DECISIONS F78). The server runs Python 3.9 with the package `cryptography` and nothing else (no py_ecc). This gate needs an interpreter like that. It used to need
# the fixed path /usr/bin/python3.9 of the development machine (or AIRS_ZKPR_SERVICE_PYTHON) and FAILED where there was none, which is every hosted runner of the continuous integration (its
# Python 3.9 comes from a tool cache and has no packages at all) and most other computers. Now, in this order: (1) the interpreter that AIRS_ZKPR_SERVICE_PYTHON names, used as it is; (2) the
# interpreter /usr/bin/python3.9 when it is what the server has (so on the development machine nothing changes); (3) an interpreter that this gate MAKES, from a Python 3.9 on the path (or the
# one under .venv39), as a virtual environment under build/ that holds the one package `cryptography` at the version that requirements-dev.txt pins (it needs that package from the network the first
# time; it is reused afterwards). When none of the three exists the gate fails and says what to do.

NAME_OF_THE_ENVIRONMENT_VARIABLE_THAT_NAMES_THE_INTERPRETER_OF_THE_SERVER = "AIRS_ZKPR_SERVICE_PYTHON"
PATH_OF_THE_INTERPRETER_OF_THE_SERVER_ON_THE_DEVELOPMENT_MACHINE = "/usr/bin/python3.9"
DIRECTORY_OF_THE_INTERPRETER_OF_THE_SERVER_THAT_THIS_GATE_MAKES_WHEN_THE_COMPUTER_HAS_NONE = PROJECT_ROOT / "build" / "interpreter_of_the_server_made_by_gate_c4_6"
SECONDS_AFTER_WHICH_THE_MAKING_OF_THE_INTERPRETER_OF_THE_SERVER_IS_CALLED_HUNG = 900


def run_a_probe_in_an_interpreter_and_return_its_standard_output_or_none_when_it_could_not_run_or_failed(interpreter_path: str, probe_program_text: str) -> Optional[str]:
  try:
    finished = subprocess.run([interpreter_path, "-c", probe_program_text], capture_output=True, text=True, timeout=60)
  except (OSError, subprocess.TimeoutExpired):
    return None
  return finished.stdout.strip() if finished.returncode == 0 else None


def an_interpreter_is_python_3_9_with_the_cryptography_package_and_without_py_ecc(interpreter_path: str) -> bool:
  version_text = run_a_probe_in_an_interpreter_and_return_its_standard_output_or_none_when_it_could_not_run_or_failed(interpreter_path, "import sys; print('%d.%d.%d' % sys.version_info[:3])")
  if version_text is None or not version_text.startswith("3.9."):
    return False
  if run_a_probe_in_an_interpreter_and_return_its_standard_output_or_none_when_it_could_not_run_or_failed(interpreter_path, "import cryptography; print('imported')") != "imported":
    return False
  # `import py_ecc` prints nothing and ends with status 0 when the package is there (the probe then returns an empty text), and fails (the probe returns None) when it is not
  return run_a_probe_in_an_interpreter_and_return_its_standard_output_or_none_when_it_could_not_run_or_failed(interpreter_path, "import py_ecc") is None


def read_the_version_of_the_cryptography_package_that_requirements_dev_txt_pins() -> str:
  for line_of_the_requirements in (PROJECT_ROOT / "requirements-dev.txt").read_text(encoding="utf-8").splitlines():
    stripped_line = line_of_the_requirements.strip()
    if stripped_line.startswith("cryptography=="):
      return stripped_line.split("==", 1)[1].split(";")[0].split("#")[0].strip()
  raise AssertionError("requirements-dev.txt has no line 'cryptography==VERSION': this gate makes the interpreter of the server with the version of cryptography that the development environment pins")


def make_or_reuse_an_interpreter_of_the_server_from_a_python_3_9_with_the_cryptography_package_alone() -> Optional[str]:
  """Returns the path of the made interpreter, or None when this computer has no Python 3.9 to make it from, or the making failed (the reason is printed)."""
  path_of_the_made_interpreter = DIRECTORY_OF_THE_INTERPRETER_OF_THE_SERVER_THAT_THIS_GATE_MAKES_WHEN_THE_COMPUTER_HAS_NONE / "bin" / "python"
  if an_interpreter_is_python_3_9_with_the_cryptography_package_and_without_py_ecc(str(path_of_the_made_interpreter)):
    return str(path_of_the_made_interpreter)
  for candidate_to_make_it_from in (shutil.which("python3.9"), str(PROJECT_ROOT / ".venv39" / "bin" / "python")):
    if candidate_to_make_it_from is None or not Path(candidate_to_make_it_from).is_file():
      continue
    version_text_of_the_candidate = run_a_probe_in_an_interpreter_and_return_its_standard_output_or_none_when_it_could_not_run_or_failed(
      candidate_to_make_it_from, "import sys; print('%d.%d.%d' % sys.version_info[:3])")
    if version_text_of_the_candidate is None or not version_text_of_the_candidate.startswith("3.9."):
      continue
    shutil.rmtree(DIRECTORY_OF_THE_INTERPRETER_OF_THE_SERVER_THAT_THIS_GATE_MAKES_WHEN_THE_COMPUTER_HAS_NONE, ignore_errors=True)
    commands_that_make_it = (
      [candidate_to_make_it_from, "-m", "venv", str(DIRECTORY_OF_THE_INTERPRETER_OF_THE_SERVER_THAT_THIS_GATE_MAKES_WHEN_THE_COMPUTER_HAS_NONE)],
      [str(path_of_the_made_interpreter), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--only-binary=:all:",
       f"cryptography=={read_the_version_of_the_cryptography_package_that_requirements_dev_txt_pins()}"])
    every_command_succeeded = True
    for command_that_makes_it in commands_that_make_it:
      try:
        finished = subprocess.run(command_that_makes_it, capture_output=True, text=True, timeout=SECONDS_AFTER_WHICH_THE_MAKING_OF_THE_INTERPRETER_OF_THE_SERVER_IS_CALLED_HUNG)
      except (OSError, subprocess.TimeoutExpired) as problem:
        print(f"      could not make an interpreter of the server from {candidate_to_make_it_from}: {' '.join(command_that_makes_it[:4])} ... did not run to its end ({problem})")
        every_command_succeeded = False
        break
      if finished.returncode != 0:
        print(f"      could not make an interpreter of the server from {candidate_to_make_it_from}: {' '.join(command_that_makes_it[:4])} ... failed with status {finished.returncode}: {finished.stderr[-600:]}")
        every_command_succeeded = False
        break
    if every_command_succeeded and an_interpreter_is_python_3_9_with_the_cryptography_package_and_without_py_ecc(str(path_of_the_made_interpreter)):
      return str(path_of_the_made_interpreter)
  return None


def choose_the_interpreter_of_the_server_and_say_how_it_was_obtained() -> Tuple[str, str]:
  path_named_by_the_person_who_runs_the_gate = os.environ.get(NAME_OF_THE_ENVIRONMENT_VARIABLE_THAT_NAMES_THE_INTERPRETER_OF_THE_SERVER, "")
  if path_named_by_the_person_who_runs_the_gate:
    return path_named_by_the_person_who_runs_the_gate, f"named by the environment variable {NAME_OF_THE_ENVIRONMENT_VARIABLE_THAT_NAMES_THE_INTERPRETER_OF_THE_SERVER}"
  if an_interpreter_is_python_3_9_with_the_cryptography_package_and_without_py_ecc(PATH_OF_THE_INTERPRETER_OF_THE_SERVER_ON_THE_DEVELOPMENT_MACHINE):
    return PATH_OF_THE_INTERPRETER_OF_THE_SERVER_ON_THE_DEVELOPMENT_MACHINE, "the system interpreter of the development machine"
  path_of_the_made_interpreter = make_or_reuse_an_interpreter_of_the_server_from_a_python_3_9_with_the_cryptography_package_alone()
  if path_of_the_made_interpreter is not None:
    return path_of_the_made_interpreter, f"made by this gate: a virtual environment of a Python 3.9 that holds the package cryptography=={read_the_version_of_the_cryptography_package_that_requirements_dev_txt_pins()} alone"
  raise AssertionError(
    f"this computer has no interpreter like the one of the server (Python 3.9 with the package cryptography and without py_ecc): {PATH_OF_THE_INTERPRETER_OF_THE_SERVER_ON_THE_DEVELOPMENT_MACHINE} is not one, "
    f"and the gate could not make one (it needs a Python 3.9 on the path, or the one under .venv39, and the network for `pip install cryptography`). Put a Python 3.9 on the path, or set "
    f"{NAME_OF_THE_ENVIRONMENT_VARIABLE_THAT_NAMES_THE_INTERPRETER_OF_THE_SERVER} to a Python 3.9 that has the cryptography package")


# ==========================================================================================================================================================================
# What the gate keeps: the package, the running services, every exchange (for check 7)

class RecordedExchange(NamedTuple):
  method: str
  url: str
  request_headers: Dict[str, str]
  request_body_octets: bytes
  status_code: int
  response_headers: Dict[str, str]
  response_body_octets: bytes


class RunningServiceProcess:
  """One service process started by this gate. `address_label` is only for messages."""

  def __init__(self, label: str, process: "subprocess.Popen[bytes]", port: int, base_url: str, data_directory: Path, standard_output_path: Path, standard_error_path: Path,
               seconds_from_start_to_listening: float):
    self.label = label
    self.process = process
    self.port = port
    self.base_url = base_url
    self.data_directory = data_directory
    self.standard_output_path = standard_output_path
    self.standard_error_path = standard_error_path
    self.seconds_from_start_to_listening = seconds_from_start_to_listening
    self.exit_status_after_being_asked_to_stop: Optional[int] = None

  def standard_output_text(self) -> str:
    return self.standard_output_path.read_text(encoding="utf-8", errors="replace")

  def standard_error_text(self) -> str:
    return self.standard_error_path.read_text(encoding="utf-8", errors="replace")


class Material:
  """The shared material of the gate: the deployment package (built once), the interpreter of the server, what has been exchanged and what must never leave."""

  def __init__(self) -> None:
    self.scratch_directory = Path(tempfile.mkdtemp(prefix="airs_zkpr_c4_6_"))
    self.site_directory = self.scratch_directory / "site"
    self.site_directory.mkdir()
    self.build_result = package_builder.build_the_files_of_the_reference_service_below(self.site_directory)
    self.package_python_directory = self.site_directory / package_builder.SERVICE_DIRECTORY_NAME_BELOW_THE_SITE / "python"
    self.working_directory_of_the_services = self.scratch_directory / "empty_working_directory"
    self.working_directory_of_the_services.mkdir()
    self.recorded_exchanges: List[RecordedExchange] = []
    self.running_services: List[RunningServiceProcess] = []
    self.running_nginx: List[RunningNginxInFrontOfAService] = []
    self.values_that_must_never_leave_the_service: Dict[str, bytes] = {}
    self.facts_of_earlier_checks: Dict[str, Any] = {}
    self.main_service: Optional[RunningServiceProcess] = None
    atexit.register(self.stop_every_service_and_remove_the_scratch_directory)

  def stop_every_service_and_remove_the_scratch_directory(self) -> None:
    for nginx in self.running_nginx:
      nginx.stop()
    for service in self.running_services:
      if service.process.poll() is None:
        service.process.kill()
        service.process.wait()
    shutil.rmtree(self.scratch_directory, ignore_errors=True)


def find_a_free_port_on_this_computer() -> int:
  with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_socket:
    probe_socket.bind(("127.0.0.1", 0))
    return int(probe_socket.getsockname()[1])


def wait_until(predicate: Callable[[], bool], timeout_seconds: float, description: str, poll_seconds: float = 0.1) -> None:
  deadline = time.monotonic() + timeout_seconds
  while time.monotonic() < deadline:
    if predicate():
      return
    time.sleep(poll_seconds)
  raise AssertionError(f"timed out after {timeout_seconds} s waiting for: {description}")


def start_a_service_process(material: Material, label: str, data_directory: Path, extra_arguments: Sequence[str] = (), port_that_the_service_must_take: Optional[int] = None,
                            public_base_url_that_the_service_is_told: Optional[str] = None) -> RunningServiceProcess:
  """Starts the service under the interpreter of the server from the deployment package. Waits for the line LISTENING (or fails with what the service said). By default the service takes a free
  port; a restart takes the port of the service it replaces (as the system service does on the server), so that its public base URL, and so its issuer string, are the same. Behind an nginx the
  public base URL is the address of the nginx (what clients use and sign), not the port that the service listens on: `public_base_url_that_the_service_is_told` is that address."""
  environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(material.scratch_directory), "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
                 "PYTHONPATH": str(material.package_python_directory)}
  last_standard_error_text = ""
  for _attempt in range(3 if port_that_the_service_must_take is None else 1):
    port = find_a_free_port_on_this_computer() if port_that_the_service_must_take is None else port_that_the_service_must_take
    base_url = f"http://127.0.0.1:{port}"
    output_directory = material.scratch_directory / "service_outputs"
    output_directory.mkdir(exist_ok=True)
    standard_output_path = output_directory / f"{label}_{port}.stdout.txt"
    standard_error_path = output_directory / f"{label}_{port}.stderr.txt"
    started = time.monotonic()
    with open(standard_output_path, "wb") as standard_output_file, open(standard_error_path, "wb") as standard_error_file:
      process = subprocess.Popen(
        [INTERPRETER_OF_THE_SERVER, "-u", "-m", "airs_zero_knowledge_privacy_recipes.reference_service.run_the_reference_service", "--data-directory", str(data_directory),
         "--public-base-url", public_base_url_that_the_service_is_told or base_url, "--port", str(port)] + list(extra_arguments),
        cwd=str(material.working_directory_of_the_services), env=environment, stdout=standard_output_file, stderr=standard_error_file)
    try:
      wait_until(lambda: "LISTENING" in standard_output_path.read_text(encoding="utf-8", errors="replace") or process.poll() is not None,
                 SECONDS_AFTER_WHICH_A_SERVICE_THAT_HAS_NOT_SAID_LISTENING_IS_CALLED_HUNG, f"the service '{label}' to say LISTENING or to end", 0.2)
    except AssertionError:
      process.kill()
      process.wait()
      raise
    if "LISTENING" in standard_output_path.read_text(encoding="utf-8", errors="replace"):
      service = RunningServiceProcess(label, process, port, base_url, data_directory, standard_output_path, standard_error_path, time.monotonic() - started)
      material.running_services.append(service)
      return service
    process.wait()
    last_standard_error_text = standard_error_path.read_text(encoding="utf-8", errors="replace")
    if "Address already in use" not in last_standard_error_text:
      break
  raise AssertionError(f"the service '{label}' ended before it said LISTENING; its error output: {last_standard_error_text[-1200:]}")


def ask_a_service_to_stop_and_wait_for_it(service: RunningServiceProcess) -> int:
  service.process.send_signal(signal.SIGTERM)
  try:
    exit_status = service.process.wait(timeout=SECONDS_AFTER_WHICH_A_SERVICE_THAT_WAS_ASKED_TO_STOP_IS_CALLED_HUNG)
  except subprocess.TimeoutExpired:
    service.process.kill()
    service.process.wait()
    raise AssertionError(f"the service '{service.label}' did not stop within {SECONDS_AFTER_WHICH_A_SERVICE_THAT_WAS_ASKED_TO_STOP_IS_CALLED_HUNG} s of SIGTERM") from None
  service.exit_status_after_being_asked_to_stop = exit_status
  return exit_status


# ---------------------------------------------------------------------------------------------------------------------------------------------------- a real nginx in front of a service

class RunningNginxInFrontOfAService:
  """A real nginx (an unprivileged process of this gate, listening on a free port of this computer) that has loaded the nginx file that the builder wrote. Like RunningServiceProcess it has
  `port` and `base_url`, which is all that the HTTP helpers of this gate use of a server."""

  def __init__(self, process: "subprocess.Popen[bytes]", port: int, base_url: str, error_log_path: Path, standard_error_path: Path, program_path: str):
    self.process = process
    self.port = port
    self.base_url = base_url
    self.error_log_path = error_log_path
    self.standard_error_path = standard_error_path
    self.program_path = program_path

  def error_log_text(self) -> str:
    return self.error_log_path.read_text(encoding="utf-8", errors="replace") if self.error_log_path.exists() else ""

  def stop(self) -> None:
    if self.process.poll() is None:
      self.process.send_signal(signal.SIGTERM)
      try:
        self.process.wait(timeout=20)
      except subprocess.TimeoutExpired:
        self.process.kill()
        self.process.wait()


def find_the_nginx_program() -> str:
  for candidate in (os.environ.get("AIRS_ZKPR_NGINX", ""), shutil.which("nginx") or "", "/usr/sbin/nginx", "/usr/local/sbin/nginx", "/usr/local/bin/nginx"):
    if candidate and os.access(candidate, os.X_OK):
      return candidate
  raise AssertionError("no nginx program was found: this gate runs a real nginx as an unprivileged process on a free port (any nginx 1.x will do); install nginx or set AIRS_ZKPR_NGINX to it")


def start_a_real_nginx_in_front_of_a_service(material: Material, label: str, port_of_nginx: int, port_of_the_service: int) -> RunningNginxInFrontOfAService:
  """Loads the builder's nginx file (nginx/airs-zkpr.conf of the built site) into a real nginx whose server block is the site's: the document root is the built public_html, and `location /` is the
  one that the site's own nginx/locations.conf has. The file names the port of the SERVER (8300); this gate's service listens on another one, so that one number is replaced in every proxy_pass line
  and nothing else (the number of lines that name the port is checked first)."""
  location_file_text = (material.site_directory / "nginx" / "airs-zkpr.conf").read_text(encoding="utf-8")
  proxy_pass_text_of_the_file = f"proxy_pass http://127.0.0.1:{package_builder.PORT_OF_THE_SERVICE_ON_THE_SERVER};"
  require_equal("the number of proxy_pass lines of the nginx file that name the port of the server", location_file_text.count(proxy_pass_text_of_the_file),
                len(package_builder.PATHS_BELOW_THE_ORIGIN_THAT_NGINX_SENDS_TO_THE_SERVICE))
  nginx_directory = material.scratch_directory / f"nginx_{label}"
  for temporary_directory_name in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
    (nginx_directory / "temp" / temporary_directory_name).mkdir(parents=True)
  (nginx_directory / "airs-zkpr.conf").write_text(location_file_text.replace(proxy_pass_text_of_the_file, f"proxy_pass http://127.0.0.1:{port_of_the_service};"), encoding="utf-8")
  configuration_text = f"""worker_processes 1;
pid {nginx_directory}/nginx.pid;
error_log {nginx_directory}/error.log info;
events {{ worker_connections 64; }}
http {{
  access_log off;
  client_body_temp_path {nginx_directory}/temp/body;
  proxy_temp_path {nginx_directory}/temp/proxy;
  fastcgi_temp_path {nginx_directory}/temp/fastcgi;
  uwsgi_temp_path {nginx_directory}/temp/uwsgi;
  scgi_temp_path {nginx_directory}/temp/scgi;
  server {{
    listen 127.0.0.1:{port_of_nginx};
    server_name rep-u-tation.com;
    root {material.site_directory}/public_html;
    include {nginx_directory}/airs-zkpr.conf;
    location / {{ try_files $uri $uri/ =404; index index.html; }}
  }}
}}
"""
  (nginx_directory / "nginx.conf").write_text(configuration_text, encoding="utf-8")
  program_path = find_the_nginx_program()
  standard_error_path = nginx_directory / "standard_error.txt"
  with open(standard_error_path, "wb") as standard_error_file:
    process = subprocess.Popen([program_path, "-p", str(nginx_directory), "-c", str(nginx_directory / "nginx.conf"), "-e", str(nginx_directory / "error.log"), "-g", "daemon off;"],
                               stdout=subprocess.DEVNULL, stderr=standard_error_file, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(material.scratch_directory)})

  def nginx_accepts_connections_or_has_ended() -> bool:
    if process.poll() is not None:
      return True
    try:
      with socket.create_connection(("127.0.0.1", port_of_nginx), timeout=0.5):
        return True
    except OSError:
      return False

  wait_until(nginx_accepts_connections_or_has_ended, 30, "nginx to accept connections or to end", 0.1)
  nginx = RunningNginxInFrontOfAService(process, port_of_nginx, f"http://127.0.0.1:{port_of_nginx}", nginx_directory / "error.log", standard_error_path, program_path)
  material.running_nginx.append(nginx)
  require_that(process.poll() is None, "nginx ended at its start",
               standard_error_path.read_text(encoding="utf-8", errors="replace")[-800:] + " | error log: " + nginx.error_log_text()[-800:])
  return nginx


# ---------------------------------------------------------------------------------------------------------------------------------------------------- HTTP, recorded

class TransportThatRecordsEveryExchangeAndAddsHeaders(HttpTransport):
  """The library's own transport with two additions that sit AROUND it: every exchange is written down for check 7, and (when asked) fixed headers are added, for example X-Real-IP,
  to play the part of another client address."""

  def __init__(self, material: Material, headers_added_to_every_request: Optional[Mapping[str, str]] = None):
    self._material = material
    self._headers_added_to_every_request = dict(headers_added_to_every_request or {})
    self._inner = UrllibHttpTransport(timeout_seconds=120.0, allow_plain_http_for_testing=True)

  def send_request(self, method: str, absolute_url: str, headers: Mapping[str, str], body_octets: Optional[bytes]) -> HttpResponse:
    merged_headers = {**headers, **self._headers_added_to_every_request}
    response = self._inner.send_request(method, absolute_url, merged_headers, body_octets)
    self._material.recorded_exchanges.append(RecordedExchange(method, absolute_url, dict(merged_headers), bytes(body_octets or b""), response.status_code, dict(response.headers),
                                                              bytes(response.body_octets)))
    return response


class RawAnswer(NamedTuple):
  status_code: int
  headers: Dict[str, str]
  body_octets: bytes

  def json_body(self) -> Any:
    return json.loads(self.body_octets.decode("utf-8"))


def send_one_http_request(material: Material, service: RunningServiceProcess, method: str, path: str, headers: Optional[Mapping[str, str]] = None,
                          body_octets: Optional[bytes] = None) -> RawAnswer:
  connection = http.client.HTTPConnection("127.0.0.1", service.port, timeout=120)
  try:
    connection.request(method, path, body=body_octets, headers=dict(headers or {}))
    response = connection.getresponse()
    answer = RawAnswer(response.status, {name.lower(): value for name, value in response.getheaders()}, response.read())
  finally:
    connection.close()
  material.recorded_exchanges.append(RecordedExchange(method, service.base_url + path, dict(headers or {}), bytes(body_octets or b""), answer.status_code, dict(answer.headers),
                                                      answer.body_octets))
  return answer


def send_raw_bytes_over_one_connection_and_read_the_status(service: RunningServiceProcess, request_octets: bytes) -> Tuple[int, bytes]:
  """For requests that http.client would refuse to make (no Content-Length on a POST): the status code and the rest of the answer."""
  with socket.create_connection(("127.0.0.1", service.port), timeout=60) as connected_socket:
    connected_socket.sendall(request_octets)
    connected_socket.shutdown(socket.SHUT_WR)
    answer_octets = b""
    while True:
      block = connected_socket.recv(65536)
      if not block:
        break
      answer_octets += block
  status_line = answer_octets.split(b"\r\n", 1)[0].decode("latin-1")
  return int(status_line.split(" ")[1]), answer_octets


def post_json_to_the_service(material: Material, service: RunningServiceProcess, path: str, document: Any, extra_headers: Optional[Mapping[str, str]] = None) -> RawAnswer:
  headers = {"Content-Type": "application/json"}
  headers.update(extra_headers or {})
  return send_one_http_request(material, service, "POST", path, headers, json.dumps(document, separators=(",", ":")).encode("utf-8"))


def read_the_description_of_the_service(material: Material, service: RunningServiceProcess, extra_headers: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
  answer = send_one_http_request(material, service, "GET", "/airs-zkpr/v1/service-info", extra_headers)
  require_equal("the status of the service description", answer.status_code, 200)
  return answer.json_body()


def make_the_clients_of_a_service(material: Material, service: RunningServiceProcess, extra_headers: Optional[Mapping[str, str]] = None
                                  ) -> Tuple[ListPublisherHttpClient, MarkPublisherHttpClient, Dict[str, Any]]:
  """The library's clients, pinned (as a relying party pins) to the public keys that the service's own seed files give -- not to what the service says about itself."""
  list_key = derive_public_key_hexadecimal_from_signing_seed_hexadecimal((service.data_directory / "list_publisher.key").read_text(encoding="ascii").strip())
  mark_key = derive_public_key_hexadecimal_from_signing_seed_hexadecimal((service.data_directory / "mark_publisher.key").read_text(encoding="ascii").strip())
  transport = TransportThatRecordsEveryExchangeAndAddsHeaders(material, extra_headers)
  return (ListPublisherHttpClient(service.base_url, [list_key], transport), MarkPublisherHttpClient(service.base_url, [mark_key], transport),
          {"list_publisher_public_key": list_key, "mark_publisher_public_key": mark_key})


# ---------------------------------------------------------------------------------------------------------------------------------------------------- people and values of the gate

def make_the_commitment_wire_text_of_a_secret(secret: int) -> str:
  return encode_field_element_as_wire_text(compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret)))


def derive_the_secret_of_a_demonstration_agent_from_the_published_phrase(published_phrase: str, agent_number: int) -> int:
  """The rule that the service PUBLISHES, implemented here independently of the service's code: SHA-256 of the phrase, a vertical bar and K in decimal, reduced into 1 .. L-1."""
  digest = hashlib.sha256((published_phrase + "|" + str(agent_number)).encode("utf-8")).digest()
  return 1 + int.from_bytes(digest, "big") % (BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L - 1)


class EnrolledTestAgent(NamedTuple):
  identity: SandboxAgentIdentity
  secret: int
  commitment_wire_text: str
  token_text: str
  position: int
  list_version: int


def remember_a_value_that_must_never_leave_the_service(material: Material, name: str, value_text: str) -> None:
  material.values_that_must_never_leave_the_service[name] = value_text.encode("utf-8")


def enroll_a_new_test_agent_through_the_public_interface(material: Material, service: RunningServiceProcess, list_client: ListPublisherHttpClient, audience_text: str,
                                                         trust_tier: str = "portable", name_for_messages: str = "agent") -> EnrolledTestAgent:
  registrar = SandboxRegistrar(service.base_url)
  identity = SandboxAgentIdentity()
  secret = generate_fresh_canonical_secret_scalar()
  commitment_wire_text = make_the_commitment_wire_text_of_a_secret(secret)
  token_text = registrar.issue_access_token_text_for_a_sandbox_agent(identity, trust_tier, int(time.time()), audience_text)
  remember_a_value_that_must_never_leave_the_service(material, f"access token of {name_for_messages}", token_text)
  remember_a_value_that_must_never_leave_the_service(material, f"secret of {name_for_messages} (decimal)", str(secret))
  remember_a_value_that_must_never_leave_the_service(material, f"secret of {name_for_messages} (hexadecimal)", format(secret, "x"))
  receipt = list_client.enroll_commitment_in_list(list_name=NAME_OF_THE_AGENTS_LIST, commitment_wire_text=commitment_wire_text, access_token_text=token_text,
                                                  confirmation_jwk=identity.confirmation_jwk, sign_signature_base_with_confirmation_key=identity.sign_signature_base)
  return EnrolledTestAgent(identity, secret, commitment_wire_text, token_text, receipt.position, receipt.list_version)


def expect_a_refusal_of_the_list_publisher(description: str, make_the_request: Callable[[], Any], expected_status_code: int, expected_reason_code: str) -> Dict[str, Any]:
  try:
    make_the_request()
  except ListPublisherRefusedRequest as refusal:
    require_equal(f"{description}: status", refusal.status_code, expected_status_code)
    require_equal(f"{description}: reason", refusal.reason_code, expected_reason_code)
    return {"case": description, "status": refusal.status_code, "reason": refusal.reason_code}
  raise AssertionError(f"{description}: the service accepted a request that it must refuse with {expected_status_code} {expected_reason_code}")


def expect_a_refusal_of_the_mark_publisher(description: str, make_the_request: Callable[[], Any], expected_status_code: int, expected_reason_code: str) -> Dict[str, Any]:
  try:
    make_the_request()
  except MarkPublisherRefusedRequest as refusal:
    require_equal(f"{description}: status", refusal.status_code, expected_status_code)
    require_equal(f"{description}: reason", refusal.reason_code, expected_reason_code)
    return {"case": description, "status": refusal.status_code, "reason": refusal.reason_code}
  raise AssertionError(f"{description}: the service accepted a request that it must refuse with {expected_status_code} {expected_reason_code}")


def make_a_signed_bad_mark(issuer_private_key_pem_text: str, issuer_origin: str, holder_secret: int, weight: int, expires_date_text: str, reason: str = "payment-fraud",
                           scope_text: Optional[str] = None) -> Dict[str, Any]:
  scope = build_scope_string_from_origin_and_period_text(issuer_origin, PERIOD_TEXT_OF_THE_GATE_MARKS) if scope_text is None else scope_text
  challenge = generate_fresh_random_challenge_field_element()
  ticket = compute_interaction_ticket(convert_text_to_field_element_by_purpose("scope", scope), holder_secret, challenge)
  return sign_reputation_mark_of_one_visit_as_a_json_object(
    issuer_private_key_pem_text, ticket_wire_text=encode_field_element_as_wire_text(ticket), scope_text=scope, challenge_wire_text=encode_field_element_as_wire_text(challenge),
    weight=weight, reason=reason, issuer_origin_text=issuer_origin, expires_date_text=expires_date_text)


def date_text_of_the_day_that_is_this_many_days_from_today(number_of_days: int) -> str:
  return (datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=number_of_days)).isoformat()


def build_shared_material() -> Material:
  return Material()


def get_the_main_service(material: Material) -> RunningServiceProcess:
  """The service that checks 1 to 4 and 7 use: started by check 1 (and again by check 4) on the data directory `main_data`, with limits so high that this gate never meets them."""
  require_that(material.main_service is not None, "check 1 has not started the main service (the checks of this gate run in order)")
  return material.main_service


ARGUMENTS_OF_A_SERVICE_WHOSE_LIMITS_THE_GATE_NEVER_MEETS = ("--maximum-reading-requests-per-address-per-minute", "100000", "--maximum-writing-requests-per-address-per-minute", "100000")


# ==========================================================================================================================================================================
# Check 1: the service starts and describes itself

def check_1_the_service_starts_from_an_empty_directory_and_describes_itself(material: Material, evidence: Dict[str, Any]) -> None:
  # The interpreter is chosen (or made) here, once, before the first service process is started: every later start in this run uses the module variable that this assignment sets (DECISIONS F78).
  global INTERPRETER_OF_THE_SERVER
  INTERPRETER_OF_THE_SERVER, how_the_interpreter_of_the_server_was_obtained = choose_the_interpreter_of_the_server_and_say_how_it_was_obtained()
  try:
    version_probe = subprocess.run([INTERPRETER_OF_THE_SERVER, "-c", "import sys; print('%d.%d.%d' % sys.version_info[:3])"], capture_output=True, text=True, timeout=60)
  except OSError as problem:  # a path that does not exist is not a returncode: it must fail with the reason, not with a bare traceback
    raise AssertionError(f"the interpreter of the server ({INTERPRETER_OF_THE_SERVER}) cannot be started ({problem}); set AIRS_ZKPR_SERVICE_PYTHON to a Python 3.9 with the cryptography package") from None
  require_that(version_probe.returncode == 0, f"the interpreter of the server ({INTERPRETER_OF_THE_SERVER}) does not run; set AIRS_ZKPR_SERVICE_PYTHON to a Python 3.9 with the cryptography package",
               version_probe.stderr[-300:])
  interpreter_version_text = version_probe.stdout.strip()
  require_that(interpreter_version_text.startswith("3.9."), f"the server runs Python 3.9 and this gate must too (found {interpreter_version_text} at {INTERPRETER_OF_THE_SERVER}; AIRS_ZKPR_SERVICE_PYTHON names another)")
  py_ecc_probe = subprocess.run([INTERPRETER_OF_THE_SERVER, "-c", "import py_ecc"], capture_output=True, text=True, timeout=60)
  require_that(py_ecc_probe.returncode != 0, "this interpreter can import py_ecc: it is not a clean test that the service needs nothing but the cryptography package (the server has no py_ecc)")
  evidence["interpreter_of_the_server"] = {"path": INTERPRETER_OF_THE_SERVER, "version": interpreter_version_text, "py_ecc_importable": False, "how_it_was_obtained": how_the_interpreter_of_the_server_was_obtained}
  evidence["package"] = {"number_of_files": len(material.build_result["files"]), "library_version": material.build_result["library_version"]}
  data_directory = material.scratch_directory / "main_data"
  data_directory.mkdir(mode=0o755)  # created with laxer modes than the service wants: the service must make it owner-only
  os.chmod(data_directory, 0o755)
  service = start_a_service_process(material, "main", data_directory, ARGUMENTS_OF_A_SERVICE_WHOSE_LIMITS_THE_GATE_NEVER_MEETS)
  material.main_service = service
  first_line = service.standard_output_text().splitlines()[0]
  require_that(f"demonstration agents enrolled at this start: {NUMBER_OF_DEMONSTRATION_AGENTS_OF_A_DEFAULT_START}" in first_line, "the first line of the service does not say that 128 demonstration agents were enrolled",
               first_line)
  evidence["seconds_from_start_to_listening_with_128_demonstration_agents"] = round(service.seconds_from_start_to_listening, 1)
  print(f"      the service (Python {interpreter_version_text}, no py_ecc) said LISTENING {service.seconds_from_start_to_listening:.1f} s after its start, with 128 demonstration agents enrolled")

  health = send_one_http_request(material, service, "GET", "/airs-zkpr/v1/health")
  require_equal("health status", health.status_code, 200)
  health_document = health.json_body()
  require_equal("health members", sorted(health_document.keys()), ["status", "unix_time"])
  require_equal("health status text", health_document["status"], "ok")
  require_that(abs(health_document["unix_time"] - time.time()) < 5, "the health time is not this moment", str(health_document))
  require_equal("health cache header", health.headers.get("cache-control"), "no-store")
  description = read_the_description_of_the_service(material, service)
  service_info_answer = send_one_http_request(material, service, "GET", "/airs-zkpr/v1/service-info")
  for header_name, expected_value in (("content-type", "application/json"), ("access-control-allow-origin", "*"), ("x-content-type-options", "nosniff")):
    require_equal(f"service-info header {header_name}", service_info_answer.headers.get(header_name), expected_value)
  preflight = send_one_http_request(material, service, "OPTIONS", "/airs-zkpr/v1/service-info", {"Origin": "https://developer.example", "Access-Control-Request-Method": "GET"})
  require_equal("preflight status", preflight.status_code, 200)
  require_equal("preflight allow-origin", preflight.headers.get("access-control-allow-origin"), "*")
  require_that("GET" in preflight.headers.get("access-control-allow-methods", ""), "the preflight does not allow GET", str(preflight.headers))
  list_clients_key = derive_public_key_hexadecimal_from_signing_seed_hexadecimal((data_directory / "list_publisher.key").read_text(encoding="ascii").strip())
  mark_clients_key = derive_public_key_hexadecimal_from_signing_seed_hexadecimal((data_directory / "mark_publisher.key").read_text(encoding="ascii").strip())
  require_equal("list_publisher_public_key of the description against the seed file", description["list_publisher_public_key"], list_clients_key)
  require_equal("mark_publisher_public_key of the description against the seed file", description["mark_publisher_public_key"], mark_clients_key)
  require_equal("sandbox flag", description["sandbox"], True)
  require_equal("library version of the description against the package", description["library_version"], material.build_result["library_version"])
  require_equal("public base URL", description["public_base_url"], service.base_url)
  require_equal("agent list names", description["agent_list_names"], [NAME_OF_THE_AGENTS_LIST])
  require_equal("marks list names", sorted(description["marks_list_names"]), sorted([NAME_OF_THE_SMALL_BAD_MARKS_LIST, NAME_OF_THE_LARGE_BAD_MARKS_LIST]))
  demonstration_description = description["demonstration_agents"]
  require_equal("number of demonstration agents", demonstration_description["number"], NUMBER_OF_DEMONSTRATION_AGENTS_OF_A_DEFAULT_START)
  require_that(PHRASE_WORDS_THAT_THE_DESCRIPTION_OF_THE_DEMONSTRATION_AGENTS_MUST_STATE in demonstration_description["secret_derivation_phrase"],
               "the published phrase does not state the rule by which the secrets are derived")
  registrar_description = description["sandbox_registrar"]
  require_equal("registrar issuer", registrar_description["issuer"], service.base_url + "/airs-zkpr/sandbox-registrar")
  require_equal("registrar tiers", registrar_description["trust_tiers_taken_by_the_agents_list"], ["sovereign", "portable", "enclave", "virtual"])
  registrar_as_a_developer_makes_it = SandboxRegistrar(service.base_url)
  published_key_of_the_registrar = {name: registrar_description["public_key"][name] for name in ("kty", "crv", "x", "y")}
  developers_key_of_the_registrar = {name: registrar_as_a_developer_makes_it.json_web_key_set["keys"][0][name] for name in ("kty", "crv", "x", "y")}
  require_equal("the registrar key that a developer derives from the published phrase against the key the service publishes", developers_key_of_the_registrar, published_key_of_the_registrar)
  # The public constants of version 1 of the sandbox are FROZEN here. Both sides above (the service and the developer's library) use the same module, so they would still agree after an accidental
  # change of a phrase or of its derivation; but every developer's earlier copy of the library would then mint tokens that the service refuses, and every earlier computation of the demonstration
  # agents would no longer match. A change of these values is a new version of the sandbox and must be made here on purpose.
  require_equal("the Registrar's public key and its identifier against the frozen values of sandbox version 1",
                {"x": published_key_of_the_registrar["x"], "y": published_key_of_the_registrar["y"], "key_identifier": registrar_description["key_identifier"]},
                {"x": FROZEN_X_OF_THE_PUBLIC_KEY_OF_THE_SANDBOX_REGISTRAR, "y": FROZEN_Y_OF_THE_PUBLIC_KEY_OF_THE_SANDBOX_REGISTRAR, "key_identifier": FROZEN_KEY_IDENTIFIER_OF_THE_SANDBOX_REGISTRAR})
  require_equal("SHA-256 of the published phrase of the Registrar against the frozen value", hashlib.sha256(registrar_description["key_derivation_phrase"].encode("utf-8")).hexdigest(),
                FROZEN_SHA256_OF_THE_PHRASE_OF_THE_SANDBOX_REGISTRAR)
  require_equal("SHA-256 of the published phrase of the demonstration agents against the frozen value",
                hashlib.sha256(demonstration_description["secret_derivation_phrase"].encode("utf-8")).hexdigest(), FROZEN_SHA256_OF_THE_PHRASE_OF_THE_DEMONSTRATION_AGENTS)
  material.facts_of_earlier_checks["audience_text"] = registrar_description["audience_of_the_list_publisher"]
  material.facts_of_earlier_checks["public_keys"] = {"list": list_clients_key, "mark": mark_clients_key}
  material.facts_of_earlier_checks["description_of_the_first_start"] = description

  list_client, _mark_client, _keys = make_the_clients_of_a_service(material, service)
  signed_root_record, published_list_text = list_client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(NAME_OF_THE_AGENTS_LIST)
  published_list = parse_published_list_text(published_list_text)
  require_equal("entries of the published list", len(published_list.entries), NUMBER_OF_DEMONSTRATION_AGENTS_OF_A_DEFAULT_START)
  require_equal("entry_count of the signed root", signed_root_record["entry_count"], NUMBER_OF_DEMONSTRATION_AGENTS_OF_A_DEFAULT_START)
  require_equal("tree depth of the signed root", signed_root_record["tree_depth"], TREE_DEPTH_OF_THE_AGENTS_LIST)
  require_equal("root of the signed record against the root recomputed from the published list", signed_root_record["root"],
                encode_field_element_as_wire_text(published_list.build_merkle_tree(TREE_DEPTH_OF_THE_AGENTS_LIST).root))
  expected_entries = [compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(
    derive_the_secret_of_a_demonstration_agent_from_the_published_phrase(demonstration_description["secret_derivation_phrase"], agent_number)))
    for agent_number in range(NUMBER_OF_DEMONSTRATION_AGENTS_OF_A_DEFAULT_START)]
  require_equal("the 128 entries of the published list against the entries recomputed from the published phrase", list(published_list.entries), expected_entries)
  marks_listing = _mark_client.fetch_marks_lists_listing()
  require_equal("marks lists with their trees", sorted((entry["list_name"], entry["marks_tree_depth"], entry["list_kind"]) for entry in marks_listing["marks_lists"]),
                sorted([(NAME_OF_THE_SMALL_BAD_MARKS_LIST, 4, "bad"), (NAME_OF_THE_LARGE_BAD_MARKS_LIST, 6, "bad")]))
  for list_summary in marks_listing["marks_lists"]:
    newest_marks_root, _marks_text = _mark_client.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(list_summary["list_name"])
    require_equal(f"mark_count of the empty list {list_summary['list_name']}", newest_marks_root["mark_count"], 0)
  print("      the 128 demonstration agents are the first 128 entries of the published list (recomputed here from the published phrase); the signed root verifies under the key of the seed file and equals the root recomputed")
  print("      the sandbox Registrar's key that a developer derives from the published phrase is the key that the service publishes; two empty bad-marks lists of 16 and 64 marks")

  directory_mode = stat.S_IMODE(os.stat(data_directory).st_mode)
  require_equal("mode of the data directory (it was made 0755 before the start)", oct(directory_mode), oct(0o700))
  modes_of_files: Dict[str, str] = {}
  for file_path in sorted(data_directory.iterdir()):
    base_name = file_path.name
    for suffix in SUFFIXES_OF_THE_FILES_THAT_SQLITE_ADDS_TEMPORARILY:
      if base_name.endswith(suffix):
        base_name = base_name[:-len(suffix)]
    require_that(base_name in FILE_NAMES_THAT_A_DATA_DIRECTORY_MAY_HOLD, f"the data directory holds a file that no part of the service explains: {file_path.name}")
    modes_of_files[file_path.name] = oct(stat.S_IMODE(os.stat(file_path).st_mode))
    require_equal(f"mode of {file_path.name}", modes_of_files[file_path.name], oct(0o600))
  require_that(set(FILE_NAMES_THAT_A_DATA_DIRECTORY_MAY_HOLD) <= set(modes_of_files), "the data directory lacks one of its five files", str(sorted(modes_of_files)))
  evidence["modes_of_the_data_directory_and_its_files"] = {"directory": oct(directory_mode), "files": modes_of_files}
  print(f"      the data directory (made 0755 before the start) is now {oct(directory_mode)}; its {len(modes_of_files)} files are all 0600: {', '.join(sorted(modes_of_files))}")
  for seed_name in ("list_publisher.key", "mark_publisher.key"):
    remember_a_value_that_must_never_leave_the_service(material, f"signing seed in {seed_name}", (data_directory / seed_name).read_text(encoding="ascii").strip())
  for standard_text_name, text in (("standard output", service.standard_output_text()), ("standard error", service.standard_error_text())):
    for value_name, value_octets in material.values_that_must_never_leave_the_service.items():
      require_that(value_octets.decode("ascii") not in text, f"the {standard_text_name} of the service holds the {value_name}")
  evidence["description_members"] = sorted(description.keys())


# ==========================================================================================================================================================================
# Check 2: enrollment and its refusals

def check_2_a_test_agent_enrolls_and_each_refusal_comes_with_its_status_and_reason(material: Material, evidence: Dict[str, Any]) -> None:
  service = get_the_main_service(material)
  audience_text = material.facts_of_earlier_checks["audience_text"]
  list_client, _mark_client, keys = make_the_clients_of_a_service(material, service)
  started = time.monotonic()
  agent = enroll_a_new_test_agent_through_the_public_interface(material, service, list_client, audience_text, name_for_messages="enrolled test agent")
  seconds_of_the_enrollment = time.monotonic() - started
  require_equal("position of the first real enrollment (after the 128 demonstration agents)", agent.position, NUMBER_OF_DEMONSTRATION_AGENTS_OF_A_DEFAULT_START)
  evidence["seconds_of_one_enrollment_into_a_list_of_129"] = round(seconds_of_the_enrollment, 2)
  signed_root_record, published_list_text = list_client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(NAME_OF_THE_AGENTS_LIST)
  published_list = parse_published_list_text(published_list_text)
  require_equal("entries after the enrollment", len(published_list.entries), NUMBER_OF_DEMONSTRATION_AGENTS_OF_A_DEFAULT_START + 1)
  require_equal("the entry at the agent's position against the commitment the agent sent", encode_field_element_as_wire_text(published_list.entries[agent.position]), agent.commitment_wire_text)
  require_equal("root of the newest signed record against the root recomputed from the list", signed_root_record["root"],
                encode_field_element_as_wire_text(published_list.build_merkle_tree(TREE_DEPTH_OF_THE_AGENTS_LIST).root))
  require_equal("the version of the newest signed record against the version the receipt names", signed_root_record["list_version"], agent.list_version)
  log_entries = list_client.fetch_public_log_entries(NAME_OF_THE_AGENTS_LIST)
  require_that(len(log_entries) >= NUMBER_OF_DEMONSTRATION_AGENTS_OF_A_DEFAULT_START + 1, "the public log has fewer entries than the list has had versions", str(len(log_entries)))
  for earlier_entry, later_entry in zip(log_entries, log_entries[1:]):
    require_equal(f"the log entry {later_entry['sequence_number']} names the hash of the one before it", later_entry["previous_entry_hash"], earlier_entry["entry_hash"])
  print(f"      a test agent enrolled at position {agent.position} in {seconds_of_the_enrollment:.2f} s; the signed root covers a list of {len(published_list.entries)} that holds its commitment; the log of {len(log_entries)} entries is a chain")
  material.facts_of_earlier_checks["enrolled_agent_commitment"] = agent.commitment_wire_text
  material.facts_of_earlier_checks["number_of_entries_after_check_2"] = len(published_list.entries)
  material.facts_of_earlier_checks["log_entries_after_check_2"] = log_entries

  registrar = SandboxRegistrar(service.base_url)
  refusals: List[Dict[str, Any]] = []

  def enroll_with(identity: Any, token_text: str, commitment_wire_text: str, list_name: str = NAME_OF_THE_AGENTS_LIST) -> Any:
    return list_client.enroll_commitment_in_list(list_name=list_name, commitment_wire_text=commitment_wire_text, access_token_text=token_text, confirmation_jwk=identity.confirmation_jwk,
                                                 sign_signature_base_with_confirmation_key=identity.sign_signature_base)

  def make_a_token(identity: Any, trust_tier: str = "portable", audience: str = audience_text) -> str:
    token_text = registrar.issue_access_token_text_for_a_sandbox_agent(identity, trust_tier, int(time.time()), audience)
    remember_a_value_that_must_never_leave_the_service(material, "access token of a refused case", token_text)
    return token_text

  fresh_commitment = make_the_commitment_wire_text_of_a_secret(generate_fresh_canonical_secret_scalar())
  refusals.append(expect_a_refusal_of_the_list_publisher("the same identity enrolls a second commitment",
                                                         lambda: enroll_with(agent.identity, make_a_token(agent.identity), fresh_commitment), 409, "identifier_already_has_an_entry"))
  other_identity = SandboxAgentIdentity()
  refusals.append(expect_a_refusal_of_the_list_publisher("another identity sends the commitment that is already on the list",
                                                         lambda: enroll_with(other_identity, make_a_token(other_identity), agent.commitment_wire_text), 409, "commitment_already_on_the_list"))
  declared_identity = SandboxAgentIdentity()
  refusals.append(expect_a_refusal_of_the_list_publisher("an agent of the tier declared",
                                                         lambda: enroll_with(declared_identity, make_a_token(declared_identity, "declared"), fresh_commitment), 403, "agent_does_not_qualify"))
  identity_of_the_token_with_another_key = SandboxAgentIdentity()
  # a Registrar that has the issuer string and the key identifier of the sandbox's but another (its own, random) key
  registrar_with_another_key = registrar_simulator.LocalTestRegistrar(
    issuer=registrar.issuer, key_identifier=material.facts_of_earlier_checks["description_of_the_first_start"]["sandbox_registrar"]["key_identifier"])
  token_of_another_key = registrar_with_another_key.issue_token_text(identity_of_the_token_with_another_key, "portable", int(time.time()), audience=audience_text)
  remember_a_value_that_must_never_leave_the_service(material, "access token signed by another key", token_of_another_key)
  refusals.append(expect_a_refusal_of_the_list_publisher("a token signed by a key that is not the Registrar's",
                                                         lambda: enroll_with(identity_of_the_token_with_another_key, token_of_another_key, fresh_commitment), 401, "token_signature_invalid"))
  audience_identity = SandboxAgentIdentity()
  refusals.append(expect_a_refusal_of_the_list_publisher("a token for another audience",
                                                         lambda: enroll_with(audience_identity, make_a_token(audience_identity, audience="somebody-else.example"), fresh_commitment), 401, "token_audience_mismatch"))
  unknown_list_identity = SandboxAgentIdentity()
  refusals.append(expect_a_refusal_of_the_list_publisher("a list that does not exist",
                                                         lambda: enroll_with(unknown_list_identity, make_a_token(unknown_list_identity), fresh_commitment, "airs-zkpr-no-such-list"), 404, "list_unknown"))
  malformed_identity = SandboxAgentIdentity()
  refusals.append(expect_a_refusal_of_the_list_publisher("a commitment that is not the wire text of a field element",
                                                         lambda: enroll_with(malformed_identity, make_a_token(malformed_identity), "banana"), 400, "commitment_malformed"))
  zero_identity = SandboxAgentIdentity()
  refusals.append(expect_a_refusal_of_the_list_publisher("the commitment zero (the marker of a removed entry)",
                                                         lambda: enroll_with(zero_identity, make_a_token(zero_identity), "0x" + "0" * 64), 400, "commitment_malformed"))
  # a request with a token and without any signature of the request, sent by hand
  unsigned_identity = SandboxAgentIdentity()
  unsigned_answer = send_one_http_request(material, service, "POST", "/airs-zkpr/v1/enrollments",
                                          {"Content-Type": "application/json", "Authorization": "Bearer " + make_a_token(unsigned_identity)},
                                          json.dumps({"list": NAME_OF_THE_AGENTS_LIST, "commitment": fresh_commitment}, separators=(",", ":")).encode("utf-8"))
  require_equal("status of a request that has no signature", unsigned_answer.status_code, 401)
  require_equal("reason of a request that has no signature", unsigned_answer.json_body().get("error"), "request_signature_invalid")
  require_that("replay" not in unsigned_answer.json_body().get("message", ""), "a request without a signature was refused as a replay", unsigned_answer.body_octets.decode("utf-8", "replace"))
  refusals.append({"case": "a request with a token and no signature of the request", "status": unsigned_answer.status_code, "reason": unsigned_answer.json_body().get("error")})
  # a replay: the exact request of an accepted enrollment is sent a second time
  recorder_of_the_replay = TransportThatRecordsEveryExchangeAndAddsHeaders(material)
  client_that_shows_its_request = ListPublisherHttpClient(service.base_url, [keys["list_publisher_public_key"]], recorder_of_the_replay)
  replay_identity = SandboxAgentIdentity()
  replay_secret = generate_fresh_canonical_secret_scalar()
  replay_commitment = make_the_commitment_wire_text_of_a_secret(replay_secret)
  remember_a_value_that_must_never_leave_the_service(material, "secret of the replay agent (decimal)", str(replay_secret))
  replay_token = make_a_token(replay_identity)
  client_that_shows_its_request.enroll_commitment_in_list(list_name=NAME_OF_THE_AGENTS_LIST, commitment_wire_text=replay_commitment, access_token_text=replay_token,
                                                          confirmation_jwk=replay_identity.confirmation_jwk, sign_signature_base_with_confirmation_key=replay_identity.sign_signature_base)
  accepted_request = [exchange for exchange in material.recorded_exchanges if exchange.method == "POST" and exchange.request_headers.get("Authorization") == "Bearer " + replay_token][-1]
  replayed = send_one_http_request(material, service, "POST", "/airs-zkpr/v1/enrollments", accepted_request.request_headers, accepted_request.request_body_octets)
  require_equal("status of the replay of an accepted enrollment", replayed.status_code, 401)
  require_equal("reason of the replay of an accepted enrollment", replayed.json_body().get("error"), "request_signature_invalid")
  require_that("replay" in replayed.json_body().get("message", ""), "the refusal of the replay does not say that the request is a replay", replayed.body_octets.decode("utf-8", "replace"))
  refusals.append({"case": "the exact request of an accepted enrollment sent again", "status": replayed.status_code, "reason": replayed.json_body().get("error")})
  evidence["refusals"] = refusals
  evidence["number_of_entries_after_check_2_with_the_replay_agent"] = material.facts_of_earlier_checks["number_of_entries_after_check_2"] + 1
  material.facts_of_earlier_checks["number_of_entries_after_check_2"] += 1  # the agent of the replay case enrolled once
  for refusal in refusals:
    print(f"      refused: {refusal['case']}: {refusal['status']} {refusal['reason']}")
  entries_text = list_client.fetch_published_list_text(NAME_OF_THE_AGENTS_LIST)
  require_equal("entries after all refusals (each refusal changed nothing; the replay agent enrolled once)", len(parse_published_list_text(entries_text).entries),
                material.facts_of_earlier_checks["number_of_entries_after_check_2"])
  material.facts_of_earlier_checks["log_entries_after_check_2"] = list_client.fetch_public_log_entries(NAME_OF_THE_AGENTS_LIST)


# ==========================================================================================================================================================================
# Check 3: issuer keys and marks

def check_3_issuer_keys_are_first_come_first_served_and_marks_go_through_the_libraries_client(material: Material, evidence: Dict[str, Any]) -> None:
  service = get_the_main_service(material)
  _list_client, mark_client, keys = make_the_clients_of_a_service(material, service)
  registration_path = "/airs-zkpr/sandbox/v1/issuer-keys"
  private_key_pem_of_shop_a, public_jwk_of_shop_a = generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk()
  private_key_pem_of_shop_b, public_jwk_of_shop_b = generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk()
  other_private_key_pem, other_public_jwk = generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk()
  for name, pem_text in (("shop A", private_key_pem_of_shop_a), ("shop B", private_key_pem_of_shop_b), ("another key", other_private_key_pem)):
    remember_a_value_that_must_never_leave_the_service(material, f"issuer private key of {name}", "".join(pem_text.strip().splitlines()[1:-1]))
  public_key_member = {"kty": "EC", "crv": "P-256", "x": public_jwk_of_shop_a["x"], "y": public_jwk_of_shop_a["y"]}
  registration_results: List[Dict[str, Any]] = []

  def register(case: str, issuer: Any, key: Any, expected_status: int, expected_error: Optional[str] = None, expected_registered: Optional[bool] = None) -> RawAnswer:
    answer = post_json_to_the_service(material, service, registration_path, {"issuer": issuer, "public_key": key})
    require_equal(f"registration '{case}': status", answer.status_code, expected_status)
    document = answer.json_body()
    if expected_error is not None:
      require_equal(f"registration '{case}': error", document.get("error"), expected_error)
    if expected_registered is not None:
      require_equal(f"registration '{case}': registered", document.get("registered"), expected_registered)
    registration_results.append({"case": case, "status": answer.status_code, "error_or_registered": document.get("error", document.get("registered"))})
    return answer

  register("shop A, first time", ISSUER_ORIGIN_OF_THE_GATE_SHOP_A, public_key_member, 201, expected_registered=True)
  register("shop A, the same key again", ISSUER_ORIGIN_OF_THE_GATE_SHOP_A, public_key_member, 200, expected_registered=False)
  register("shop A, extra members of the key are dropped and the same key is still the same key", ISSUER_ORIGIN_OF_THE_GATE_SHOP_A, dict(public_key_member, kid="whatever"), 200, expected_registered=False)
  register("shop A, another key", ISSUER_ORIGIN_OF_THE_GATE_SHOP_A, {"kty": "EC", "crv": "P-256", "x": other_public_jwk["x"], "y": other_public_jwk["y"]}, 409, "issuer_already_registered_with_another_key")
  register("shop B, first time", ISSUER_ORIGIN_OF_THE_GATE_SHOP_B, {"kty": "EC", "crv": "P-256", "x": public_jwk_of_shop_b["x"], "y": public_jwk_of_shop_b["y"]}, 201, expected_registered=True)
  register("an origin with a path", "https://shop.example/path", public_key_member, 400, "issuer_origin_malformed")
  register("an origin that is not canonical (upper case)", "https://Shop.Example", public_key_member, 400, "issuer_origin_malformed")
  register("an issuer that is not a text", 12345, public_key_member, 400, "issuer_origin_malformed")
  register("a key of another curve", "https://shop-c.c4-6.example", dict(public_key_member, crv="P-384"), 400, "public_key_malformed")
  register("a key of another type", "https://shop-c.c4-6.example", dict(public_key_member, kty="OKP"), 400, "public_key_malformed")
  register("a key without y", "https://shop-c.c4-6.example", {"kty": "EC", "crv": "P-256", "x": public_key_member["x"]}, 400, "public_key_malformed")
  register("a point that is not on the curve", "https://shop-c.c4-6.example", dict(public_key_member, y=public_key_member["x"]), 400, "public_key_malformed")
  register("a key that is not an object", "https://shop-c.c4-6.example", "not-a-key", 400, "public_key_malformed")
  body_malformed_cases = (("a body that is not an object", b"[1,2]"), ("a body that is not JSON", b"{not json"), ("an object with a member too many", json.dumps({"issuer": ISSUER_ORIGIN_OF_THE_GATE_SHOP_A, "public_key": public_key_member, "x": 1}).encode("utf-8")),
                          ("an object with the same member twice", b'{"issuer":"https://shop-d.c4-6.example","issuer":"https://shop-e.c4-6.example","public_key":{}}'), ("a body that is not UTF-8", b"\xff\xfe{}"))
  for case, body_octets in body_malformed_cases:
    answer = send_one_http_request(material, service, "POST", registration_path, {"Content-Type": "application/json"}, body_octets)
    require_equal(f"registration '{case}': status", answer.status_code, 400)
    require_equal(f"registration '{case}': error", answer.json_body().get("error"), "body_malformed")
    registration_results.append({"case": case, "status": 400, "error_or_registered": "body_malformed"})
  answer = send_one_http_request(material, service, "POST", registration_path, {"Content-Type": "text/plain"}, b"{}")
  require_equal("registration with another content type: status", answer.status_code, 415)
  registration_results.append({"case": "another content type", "status": 415, "error_or_registered": answer.json_body().get("error")})
  answer = send_one_http_request(material, service, "POST", registration_path, {"Content-Type": "application/json"}, b"x" * 3000)
  require_equal("registration with a body over the limit: status", answer.status_code, 413)
  registration_results.append({"case": "a body of 3000 octets", "status": 413, "error_or_registered": answer.json_body().get("error")})
  status_without_length, _octets = send_raw_bytes_over_one_connection_and_read_the_status(
    service, b"POST " + registration_path.encode("ascii") + b" HTTP/1.0\r\nContent-Type: application/json\r\n\r\n")
  require_equal("registration without a Content-Length: status", status_without_length, 411)
  registration_results.append({"case": "no Content-Length", "status": status_without_length, "error_or_registered": "length_required"})
  answer = send_one_http_request(material, service, "GET", registration_path)
  require_equal("registration path with GET: status", answer.status_code, 405)
  require_equal("registration path with GET: Allow header", answer.headers.get("allow"), "POST")
  registration_results.append({"case": "GET on the registration path", "status": 405, "error_or_registered": "method_not_allowed"})
  evidence["issuer_key_registrations"] = registration_results
  print(f"      issuer key registration: {len(registration_results)} cases, each with the status and the error code that the interface promises")

  expires_tomorrow = date_text_of_the_day_that_is_this_many_days_from_today(1)
  holder_secrets = [generate_fresh_canonical_secret_scalar() for _ in range(8)]
  for index, holder_secret in enumerate(holder_secrets):
    remember_a_value_that_must_never_leave_the_service(material, f"secret of mark holder {index}", str(holder_secret))
  receipts = []
  marks_of_shop_a = []
  for holder_secret in holder_secrets[:QUOTA_OF_ACTIVE_MARKS_PER_ISSUER_ON_THE_SMALL_LIST]:
    mark = make_a_signed_bad_mark(private_key_pem_of_shop_a, ISSUER_ORIGIN_OF_THE_GATE_SHOP_A, holder_secret, 3, expires_tomorrow)
    receipt = mark_client.post_mark(NAME_OF_THE_SMALL_BAD_MARKS_LIST, mark)
    require_that(receipt.mark_was_new, "the Mark Publisher did not take a new mark as new")
    marks_of_shop_a.append(mark)
    receipts.append(receipt)
  require_equal("the positions of the first marks", [receipt.position for receipt in receipts], list(range(QUOTA_OF_ACTIVE_MARKS_PER_ISSUER_ON_THE_SMALL_LIST)))
  newest_marks_root, marks_text = mark_client.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(NAME_OF_THE_SMALL_BAD_MARKS_LIST)
  require_equal("mark_count of the signed marks root", newest_marks_root["mark_count"], QUOTA_OF_ACTIVE_MARKS_PER_ISSUER_ON_THE_SMALL_LIST)
  require_equal("marks on the published marks list", len(parse_published_marks_list_text(marks_text).marks), QUOTA_OF_ACTIVE_MARKS_PER_ISSUER_ON_THE_SMALL_LIST)
  refusal_cases: List[Dict[str, Any]] = []
  refusal_cases.append(expect_a_refusal_of_the_mark_publisher(
    "the fifth active mark of one issuer (quota of four on the small list)",
    lambda: mark_client.post_mark(NAME_OF_THE_SMALL_BAD_MARKS_LIST, make_a_signed_bad_mark(private_key_pem_of_shop_a, ISSUER_ORIGIN_OF_THE_GATE_SHOP_A, holder_secrets[4], 3, expires_tomorrow)),
    403, "issuer_quota_reached"))
  private_key_pem_of_the_unregistered_shop, _unregistered_jwk = generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk()
  refusal_cases.append(expect_a_refusal_of_the_mark_publisher(
    "a mark of an issuer that never registered a key",
    lambda: mark_client.post_mark(NAME_OF_THE_SMALL_BAD_MARKS_LIST, make_a_signed_bad_mark(private_key_pem_of_the_unregistered_shop, ISSUER_ORIGIN_OF_THE_GATE_SHOP_THAT_NEVER_REGISTERS,
                                                                                        holder_secrets[5], 3, expires_tomorrow)), 403, "issuer_unknown"))
  refusal_cases.append(expect_a_refusal_of_the_mark_publisher(
    "a mark of shop B signed with the key of shop A",
    lambda: mark_client.post_mark(NAME_OF_THE_LARGE_BAD_MARKS_LIST, make_a_signed_bad_mark(private_key_pem_of_shop_a, ISSUER_ORIGIN_OF_THE_GATE_SHOP_B, holder_secrets[5], 3, expires_tomorrow)),
    401, "signature_invalid"))
  refusal_cases.append(expect_a_refusal_of_the_mark_publisher(
    "a weight above the maximum of the sandbox lists",
    lambda: mark_client.post_mark(NAME_OF_THE_LARGE_BAD_MARKS_LIST, make_a_signed_bad_mark(private_key_pem_of_shop_b, ISSUER_ORIGIN_OF_THE_GATE_SHOP_B, holder_secrets[6],
                                                                                        MAXIMUM_WEIGHT_OF_A_MARK_ON_THE_SANDBOX_LISTS + 1, expires_tomorrow)), 400, "weight_not_allowed"))
  refusal_cases.append(expect_a_refusal_of_the_mark_publisher(
    "an expiry that is further away than the two days of the sandbox lists",
    lambda: mark_client.post_mark(NAME_OF_THE_LARGE_BAD_MARKS_LIST, make_a_signed_bad_mark(private_key_pem_of_shop_b, ISSUER_ORIGIN_OF_THE_GATE_SHOP_B, holder_secrets[6], 3,
                                                                                        date_text_of_the_day_that_is_this_many_days_from_today(30))), 400, "expiry_too_far_in_the_future"))
  refusal_cases.append(expect_a_refusal_of_the_mark_publisher(
    "an expiry that is today (it has come)",
    lambda: mark_client.post_mark(NAME_OF_THE_LARGE_BAD_MARKS_LIST, make_a_signed_bad_mark(private_key_pem_of_shop_b, ISSUER_ORIGIN_OF_THE_GATE_SHOP_B, holder_secrets[6], 3,
                                                                                        date_text_of_the_day_that_is_this_many_days_from_today(0))), 400, "mark_already_expired"))
  refusal_cases.append(expect_a_refusal_of_the_mark_publisher(
    "a scope of another origin (a shop marks only visits to itself)",
    lambda: mark_client.post_mark(NAME_OF_THE_LARGE_BAD_MARKS_LIST, make_a_signed_bad_mark(private_key_pem_of_shop_b, ISSUER_ORIGIN_OF_THE_GATE_SHOP_B, holder_secrets[6], 3, expires_tomorrow,
                                                                                        scope_text=build_scope_string_from_origin_and_period_text(ISSUER_ORIGIN_OF_THE_GATE_SHOP_A, PERIOD_TEXT_OF_THE_GATE_MARKS))),
    403, "scope_is_not_the_issuers_own"))
  refusal_cases.append(expect_a_refusal_of_the_mark_publisher(
    "a reason that belongs to a good list, offered to a bad list",
    lambda: mark_client.post_mark(NAME_OF_THE_LARGE_BAD_MARKS_LIST, make_a_signed_bad_mark(private_key_pem_of_shop_b, ISSUER_ORIGIN_OF_THE_GATE_SHOP_B, holder_secrets[6], 3, expires_tomorrow,
                                                                                        reason="good-standing")), 400, "reason_not_for_this_list"))
  refusal_cases.append(expect_a_refusal_of_the_mark_publisher(
    "a list that does not exist",
    lambda: mark_client.post_mark("airs-zkpr-no-such-marks-list", make_a_signed_bad_mark(private_key_pem_of_shop_b, ISSUER_ORIGIN_OF_THE_GATE_SHOP_B, holder_secrets[6], 3, expires_tomorrow)),
    404, "list_unknown"))
  again = mark_client.post_mark(NAME_OF_THE_SMALL_BAD_MARKS_LIST, marks_of_shop_a[0])
  require_that(not again.mark_was_new, "the same mark sent again was taken as new")
  require_equal("position of the mark that was sent again", again.position, receipts[0].position)
  evidence["mark_refusals"] = refusal_cases
  for refusal in refusal_cases:
    print(f"      refused by the Mark Publisher: {refusal['case']}: {refusal['status']} {refusal['reason']}")
  mark_to_withdraw = parse_one_reputation_mark_from_a_json_value_strictly(marks_of_shop_a[1])
  withdrawal_receipt = mark_client.post_withdrawal(NAME_OF_THE_SMALL_BAD_MARKS_LIST, sign_withdrawal_of_one_mark_as_a_json_object(private_key_pem_of_shop_a, mark_to_withdraw, int(time.time())))
  require_that(withdrawal_receipt.withdrawal_changed_the_list, "a withdrawal of an active mark did not change the list")
  newest_marks_root_after, marks_text_after = mark_client.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(NAME_OF_THE_SMALL_BAD_MARKS_LIST)
  require_equal("mark_count after a withdrawal", newest_marks_root_after["mark_count"], QUOTA_OF_ACTIVE_MARKS_PER_ISSUER_ON_THE_SMALL_LIST - 1)
  require_equal("marks on the list after a withdrawal", len(parse_published_marks_list_text(marks_text_after).marks), QUOTA_OF_ACTIVE_MARKS_PER_ISSUER_ON_THE_SMALL_LIST - 1)
  # The library's function puts the issuer of the MARK into a withdrawal (shop A), so a withdrawal that shop B signs for a mark of shop A is checked under the keys of shop A and fails there.
  withdrawal_of_a_foreign_mark = sign_withdrawal_of_one_mark_as_a_json_object(private_key_pem_of_shop_b, parse_one_reputation_mark_from_a_json_value_strictly(marks_of_shop_a[2]), int(time.time()))
  evidence["foreign_withdrawal_refusal"] = expect_a_refusal_of_the_mark_publisher(
    "a withdrawal of a mark of shop A that is signed with the key of shop B", lambda: mark_client.post_withdrawal(NAME_OF_THE_SMALL_BAD_MARKS_LIST, withdrawal_of_a_foreign_mark), 401,
    "signature_invalid")
  # A withdrawal that names shop B as the issuer and the digest of a mark of shop A gets the answer that a mark which is not on the list gets: nobody can probe which marks of OTHER issuers the list holds.
  never_posted_mark_of_shop_b = make_a_signed_bad_mark(private_key_pem_of_shop_b, ISSUER_ORIGIN_OF_THE_GATE_SHOP_B, holder_secrets[7], 3, expires_tomorrow)
  withdrawal_of_a_mark_that_was_never_posted = sign_withdrawal_of_one_mark_as_a_json_object(private_key_pem_of_shop_b, parse_one_reputation_mark_from_a_json_value_strictly(never_posted_mark_of_shop_b),
                                                                                              int(time.time()))
  evidence["withdrawal_of_a_mark_that_was_never_posted"] = expect_a_refusal_of_the_mark_publisher(
    "a withdrawal of a mark that was never posted", lambda: mark_client.post_withdrawal(NAME_OF_THE_SMALL_BAD_MARKS_LIST, withdrawal_of_a_mark_that_was_never_posted), 404, "mark_unknown")
  withdrawal_that_names_the_mark_of_another_issuer = dict(withdrawal_of_a_mark_that_was_never_posted, mark_digest=withdrawal_of_a_foreign_mark["mark_digest"])
  evidence["withdrawal_that_names_the_mark_of_another_issuer"] = expect_a_refusal_of_the_mark_publisher(
    "a withdrawal by shop B that names the digest of a mark of shop A", lambda: mark_client.post_withdrawal(NAME_OF_THE_SMALL_BAD_MARKS_LIST, withdrawal_that_names_the_mark_of_another_issuer), 404,
    "mark_unknown")
  require_equal("the version of the small marks list after three refused withdrawals (nothing changed)", mark_client.fetch_signed_marks_root_records(NAME_OF_THE_SMALL_BAD_MARKS_LIST)[0]["list_version"],
                newest_marks_root_after["list_version"])
  print(f"      {QUOTA_OF_ACTIVE_MARKS_PER_ISSUER_ON_THE_SMALL_LIST} marks of shop A went through the library's client, the same mark again changed nothing, a withdrawal took one off, a foreign withdrawal was refused "
        f"({evidence['foreign_withdrawal_refusal']['status']} {evidence['foreign_withdrawal_refusal']['reason']})")
  material.facts_of_earlier_checks["marks_state"] = {"small_list_mark_count": QUOTA_OF_ACTIVE_MARKS_PER_ISSUER_ON_THE_SMALL_LIST - 1, "small_list_version": newest_marks_root_after["list_version"],
                                                     "public_jwk_of_shop_a": public_key_member, "other_public_jwk": {"kty": "EC", "crv": "P-256", "x": other_public_jwk["x"], "y": other_public_jwk["y"]}}


# ==========================================================================================================================================================================
# Check 4: restart

def check_4_a_restart_on_the_same_data_directory_keeps_everything_and_enrolls_nobody_again(material: Material, evidence: Dict[str, Any]) -> None:
  service = get_the_main_service(material)
  list_client, mark_client, keys = make_the_clients_of_a_service(material, service)
  before_signed_root, before_list_text = list_client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(NAME_OF_THE_AGENTS_LIST)
  before_log = list_client.fetch_public_log_entries(NAME_OF_THE_AGENTS_LIST)
  before_marks_root, before_marks_text = mark_client.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(NAME_OF_THE_SMALL_BAD_MARKS_LIST)
  before_description = read_the_description_of_the_service(material, service)
  exit_status = ask_a_service_to_stop_and_wait_for_it(service)
  require_equal("exit status of a service that was sent SIGTERM", exit_status, 0)
  require_that(service.standard_output_text().rstrip().endswith("STOPPED"), "the service did not say STOPPED before it ended", service.standard_output_text()[-200:])
  require_equal("what the service wrote on its error output in its whole life", service.standard_error_text(), "")
  print(f"      SIGTERM: exit status {exit_status}, the last line is STOPPED, nothing was written on the error output")
  restarted = start_a_service_process(material, "main_restarted", service.data_directory, ARGUMENTS_OF_A_SERVICE_WHOSE_LIMITS_THE_GATE_NEVER_MEETS, port_that_the_service_must_take=service.port)
  material.main_service = restarted
  first_line = restarted.standard_output_text().splitlines()[0]
  require_that("demonstration agents enrolled at this start: 0" in first_line, "the restarted service enrolled demonstration agents again", first_line)
  evidence["seconds_from_restart_to_listening"] = round(restarted.seconds_from_start_to_listening, 1)
  list_client_after, mark_client_after, keys_after = make_the_clients_of_a_service(material, restarted)
  require_equal("public keys after the restart", keys_after, keys)
  after_signed_root, after_list_text = list_client_after.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(NAME_OF_THE_AGENTS_LIST)
  require_equal("the published list after the restart", after_list_text, before_list_text)
  require_equal("the root of the signed record after the restart (the publisher re-signs, so only the time and the signature may differ)", after_signed_root["root"], before_signed_root["root"])
  require_that(after_signed_root["issued_at"] >= before_signed_root["issued_at"], "the signed root after the restart is older than the one before")
  require_equal("the list version after the restart", after_signed_root["list_version"], before_signed_root["list_version"])
  after_log = list_client_after.fetch_public_log_entries(NAME_OF_THE_AGENTS_LIST)
  require_equal("the public log after the restart begins with the log before it", after_log[:len(before_log)], before_log)
  after_marks_root, after_marks_text = mark_client_after.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(NAME_OF_THE_SMALL_BAD_MARKS_LIST)
  require_equal("the published marks list after the restart", after_marks_text, before_marks_text)
  require_equal("the marks root after the restart", after_marks_root["root"], before_marks_root["root"])
  after_description = read_the_description_of_the_service(material, restarted)
  require_equal("the whole description of the service after the restart (same port, same data directory: the keys, the Registrar, the lists, the number of issuers, the limits)", after_description,
                before_description)
  marks_state = material.facts_of_earlier_checks["marks_state"]
  same_key_again = post_json_to_the_service(material, restarted, "/airs-zkpr/sandbox/v1/issuer-keys", {"issuer": ISSUER_ORIGIN_OF_THE_GATE_SHOP_A, "public_key": marks_state["public_jwk_of_shop_a"]})
  require_equal("registering shop A's key again after the restart", (same_key_again.status_code, same_key_again.json_body().get("registered")), (200, False))
  other_key = post_json_to_the_service(material, restarted, "/airs-zkpr/sandbox/v1/issuer-keys", {"issuer": ISSUER_ORIGIN_OF_THE_GATE_SHOP_A, "public_key": marks_state["other_public_jwk"]})
  require_equal("registering another key for shop A after the restart", other_key.status_code, 409)
  agent = enroll_a_new_test_agent_through_the_public_interface(material, restarted, list_client_after, material.facts_of_earlier_checks["audience_text"], name_for_messages="agent after the restart")
  require_equal("position of an enrollment after the restart", agent.position, material.facts_of_earlier_checks["number_of_entries_after_check_2"])
  material.facts_of_earlier_checks["number_of_entries_after_check_2"] += 1
  print(f"      restarted on the same data directory in {restarted.seconds_from_start_to_listening:.1f} s: no demonstration agent enrolled again, same keys, same list, log, marks and issuer keys; "
        f"a new agent enrolled at position {agent.position}")


# ==========================================================================================================================================================================
# Check 5: limits

def check_5_the_limits_answer_with_their_status_and_leave_other_addresses_and_the_health_path_alone(material: Material, evidence: Dict[str, Any]) -> None:
  data_directory = material.scratch_directory / "limits_data"
  data_directory.mkdir(mode=0o755)
  service = start_a_service_process(material, "limits", data_directory, ["--number-of-demonstration-agents", "0", "--maximum-live-entries-in-all-agent-lists", "2",
                                                                          "--maximum-reading-requests-per-address-per-minute", "10", "--maximum-writing-requests-per-address-per-minute", "3",
                                                                          "--maximum-requests-in-flight", "2"])
  require_equal("mode of the data directory of the limits instance (made 0755 before the start)", oct(stat.S_IMODE(os.stat(data_directory).st_mode)), oct(0o700))
  results: Dict[str, Any] = {}
  address_of_the_reader = {"X-Real-IP": "192.0.2.1"}
  statuses_of_the_reads = [send_one_http_request(material, service, "GET", "/airs-zkpr/v1/lists", address_of_the_reader).status_code for _ in range(10)]
  require_equal("the ten reads that the limit allows", statuses_of_the_reads, [200] * 10)
  refused_read = send_one_http_request(material, service, "GET", "/airs-zkpr/v1/lists", address_of_the_reader)
  require_equal("the eleventh read of one address in one minute: status", refused_read.status_code, 429)
  require_equal("the eleventh read: Retry-After", refused_read.headers.get("retry-after"), "60")
  require_equal("the eleventh read: error", refused_read.json_body().get("error"), "too_many_requests")
  results["eleventh_read"] = {"status": refused_read.status_code, "retry_after": refused_read.headers.get("retry-after")}
  health_while_the_address_is_over_its_limit = send_one_http_request(material, service, "GET", "/airs-zkpr/v1/health", address_of_the_reader)
  require_equal("the health path while the address is over its limit", health_while_the_address_is_over_its_limit.status_code, 200)
  other_address_read = send_one_http_request(material, service, "GET", "/airs-zkpr/v1/lists", {"X-Real-IP": "192.0.2.2"})
  require_equal("a read from another address", other_address_read.status_code, 200)
  malformed_header_read = send_one_http_request(material, service, "GET", "/airs-zkpr/v1/lists", {"X-Real-IP": "not-an-address"})
  require_equal("a read whose X-Real-IP is not an address (counted as the address of the connection: 127.0.0.1, which has made no read yet)", malformed_header_read.status_code, 200)
  for _ in range(9):
    send_one_http_request(material, service, "GET", "/airs-zkpr/v1/lists", {"X-Real-IP": "garbage"})
  tenth_garbage_header_read = send_one_http_request(material, service, "GET", "/airs-zkpr/v1/lists", {"X-Real-IP": "also not an address"})
  require_equal("the reads with an unusable X-Real-IP all count against the address of the connection: the eleventh is refused", tenth_garbage_header_read.status_code, 429)
  print("      reads: ten allowed, the eleventh of one address refused with 429 and Retry-After 60; another address and the health path are not affected; an unusable X-Real-IP counts against the connection's address")

  address_of_the_writer = {"X-Real-IP": "192.0.2.3"}
  list_client, _mark_client, _keys = make_the_clients_of_a_service(material, service, address_of_the_writer)
  audience_text = read_the_description_of_the_service(material, service, address_of_the_writer)["sandbox_registrar"]["audience_of_the_list_publisher"]
  first = enroll_a_new_test_agent_through_the_public_interface(material, service, list_client, audience_text, name_for_messages="limits agent 1")
  second = enroll_a_new_test_agent_through_the_public_interface(material, service, list_client, audience_text, name_for_messages="limits agent 2")
  require_equal("positions of the two enrollments that the cap allows", [first.position, second.position], [0, 1])
  expect_a_refusal_of_the_list_publisher("the third enrollment at the cap of two entries", lambda: enroll_a_new_test_agent_through_the_public_interface(
    material, service, list_client, audience_text, name_for_messages="limits agent 3"), 409, "sandbox_is_full")
  fourth_write = post_json_to_the_service(material, service, "/airs-zkpr/sandbox/v1/issuer-keys", {"issuer": "https://shop.limits.example", "public_key": {}}, address_of_the_writer)
  require_equal("the fourth write of one address in one minute (limit three): status", fourth_write.status_code, 429)
  require_equal("the fourth write: Retry-After", fourth_write.headers.get("retry-after"), "60")
  read_by_the_writer = send_one_http_request(material, service, "GET", "/airs-zkpr/v1/lists", address_of_the_writer)
  require_equal("a read by the address whose writes are used up (reads are counted apart)", read_by_the_writer.status_code, 200)
  other_writer = post_json_to_the_service(material, service, "/airs-zkpr/sandbox/v1/issuer-keys", {"issuer": "https://shop.limits.example", "public_key": {}}, {"X-Real-IP": "192.0.2.4"})
  require_equal("a write from another address (a malformed key: 400, not 429)", other_writer.status_code, 400)
  results["fourth_write"] = {"status": fourth_write.status_code, "retry_after": fourth_write.headers.get("retry-after")}
  print("      writes: two enrollments, the third refused with 409 sandbox_is_full at the cap, the fourth write refused with 429; reads of that address and writes of another are not affected")

  address_of_the_stallers = "192.0.2.5"
  stalled_sockets: List[socket.socket] = []
  try:
    for _ in range(2):
      stalled_socket = socket.create_connection(("127.0.0.1", service.port), timeout=60)
      stalled_socket.sendall(b"POST /airs-zkpr/sandbox/v1/issuer-keys HTTP/1.1\r\nHost: x\r\nX-Real-IP: " + address_of_the_stallers.encode("ascii")
                             + b"\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"a\":1}")
      stalled_sockets.append(stalled_socket)
    busy_answers: List[RawAnswer] = []

    def the_service_says_it_is_busy() -> bool:
      answer = send_one_http_request(material, service, "GET", "/airs-zkpr/v1/health", {"X-Real-IP": "192.0.2.6"})
      if answer.status_code == 503:
        busy_answers.append(answer)
        return True
      return False

    wait_until(the_service_says_it_is_busy, 30, "the service to answer 503 while two requests hold its two slots", 0.2)
    require_equal("the busy answer: error", busy_answers[-1].json_body().get("error"), "service_busy")
    require_equal("the busy answer: Retry-After", busy_answers[-1].headers.get("retry-after"), "2")
    results["busy"] = {"status": busy_answers[-1].status_code, "retry_after": busy_answers[-1].headers.get("retry-after")}
  finally:
    for stalled_socket in stalled_sockets:
      stalled_socket.close()

  def the_service_answers_again() -> bool:
    return send_one_http_request(material, service, "GET", "/airs-zkpr/v1/health", {"X-Real-IP": "192.0.2.6"}).status_code == 200

  wait_until(the_service_answers_again, 30, "the service to answer again after the stalled requests ended", 0.2)
  print("      two stalled requests held both slots: a third request got 503 service_busy with Retry-After 2; when the stalled requests ended the service answered again")
  evidence["results"] = results
  exit_status = ask_a_service_to_stop_and_wait_for_it(service)
  require_equal("exit status of the limits instance", exit_status, 0)


# ==========================================================================================================================================================================
# Check 6: the pieces alone

class ManualClock:
  def __init__(self, unix_seconds: float = 1000.0):
    self.unix_seconds = unix_seconds

  def __call__(self) -> float:
    return self.unix_seconds


def raise_an_error_whose_message_stands_for_a_part_of_a_request_in_the_test_of_the_error_reporter() -> None:
  raise RuntimeError("PART-OF-A-REQUEST-THAT-MUST-NOT-BE-REPORTED")


def check_6_the_counter_the_address_rules_the_bound_the_issuer_directory_and_the_composite_alone(material: Material, evidence: Dict[str, Any]) -> None:
  # --- the counter
  clock = ManualClock(1000.0)
  counter = SlidingWindowCounterOfRequestsPerClientAddress(3, 60.0, clock)
  decisions = []
  for offset in (0.0, 1.0, 2.0, 3.0, 3.5):
    clock.unix_seconds = 1000.0 + offset
    decisions.append(counter.this_request_is_allowed_and_is_counted("198.51.100.1"))
  require_equal("three allowed, then two refused (refused requests are not counted)", decisions, [True, True, True, False, False])
  clock.unix_seconds = 1060.0
  require_that(counter.this_request_is_allowed_and_is_counted("198.51.100.1"), "a request exactly one window after the first is not allowed although the first has left the window")
  clock.unix_seconds = 1060.1
  require_that(not counter.this_request_is_allowed_and_is_counted("198.51.100.1"), "the window holds 1001, 1002 and 1060 and must refuse a fourth")
  clock.unix_seconds = 1061.0
  require_that(counter.this_request_is_allowed_and_is_counted("198.51.100.1"), "the request of 1001 has left the window at 1061: one more is allowed")
  require_that(counter.this_request_is_allowed_and_is_counted("198.51.100.2"), "another address has its own window")
  bounded_counter = SlidingWindowCounterOfRequestsPerClientAddress(1, 60.0, clock, maximum_number_of_addresses_remembered=3)
  for index in range(5):
    require_that(bounded_counter.this_request_is_allowed_and_is_counted(f"203.0.113.{index}"), "a first request of a new address is refused")
  require_equal("the number of addresses that a counter with room for three remembers after five", bounded_counter.number_of_addresses_remembered(), 3)
  require_that(not bounded_counter.this_request_is_allowed_and_is_counted("203.0.113.4"), "the most recent address was forgotten: its second request must be refused")
  require_that(bounded_counter.this_request_is_allowed_and_is_counted("203.0.113.0"), "the oldest address was forgotten, so it starts afresh (the documented price of a bounded memory)")
  # --- the address rules
  address_cases = (({"REMOTE_ADDR": "127.0.0.1", "HTTP_X_REAL_IP": "198.51.100.7"}, "198.51.100.7"), ({"REMOTE_ADDR": "127.0.0.1", "HTTP_X_REAL_IP": " 198.51.100.7 "}, "198.51.100.7"),
                   ({"REMOTE_ADDR": "127.0.0.1", "HTTP_X_REAL_IP": "garbage"}, "127.0.0.1"), ({"REMOTE_ADDR": "127.0.0.1"}, "127.0.0.1"),
                   ({"REMOTE_ADDR": "203.0.113.5", "HTTP_X_REAL_IP": "198.51.100.7"}, "203.0.113.5"), ({"REMOTE_ADDR": "::1", "HTTP_X_REAL_IP": "2001:DB8:0:0:0:0:0:1"}, "2001:db8::1"),
                   ({}, "unknown"))
  for environ, expected_address in address_cases:
    require_equal(f"the client address for {environ}", find_the_client_address_of_a_request(environ), expected_address)
  # --- the bound
  bound = BoundOnRequestsBeingHandledAtTheSameMoment(2)
  require_equal("two entries into a bound of two, then a refusal", [bound.try_to_enter(), bound.try_to_enter(), bound.try_to_enter()], [True, True, False])
  bound.leave()
  require_that(bound.try_to_enter(), "a place that was left is not free again")
  # --- the sandbox issuer directory
  with tempfile.TemporaryDirectory(prefix="airs_zkpr_c4_6_directory_") as directory_text:
    directory = SandboxIssuerKeyDirectoryInSqlite(Path(directory_text) / "issuers.sqlite", maximum_number_of_issuers=2)
    _pem_one, jwk_one = generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk()
    _pem_two, jwk_two = generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk()
    _pem_three, jwk_three = generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk()
    require_equal("the first registration", directory.register_the_public_key_of_a_sandbox_issuer("https://one.example", jwk_one), True)
    require_equal("the same key again", directory.register_the_public_key_of_a_sandbox_issuer("https://one.example", jwk_one), False)
    require_equal("the second origin", directory.register_the_public_key_of_a_sandbox_issuer("https://two.example", jwk_two), True)
    try:
      directory.register_the_public_key_of_a_sandbox_issuer("https://three.example", jwk_three)
      raise AssertionError("a third issuer was registered in a directory that takes two")
    except SandboxIssuerRegistrationRefused as refusal:
      require_equal("the refusal at the capacity", refusal.reason_code, "sandbox_issuer_capacity_reached")
    try:
      directory.register_the_public_key_of_a_sandbox_issuer("https://one.example", jwk_two)
      raise AssertionError("another key was registered for an origin that has a key")
    except SandboxIssuerRegistrationRefused as refusal:
      require_equal("the refusal of another key", refusal.reason_code, "issuer_already_registered_with_another_key")
    require_equal("the key that the directory gives for an origin that is registered, with no member that was not sent", sorted(directory.public_keys_of_this_issuer("https://one.example")[0].keys()),
                  ["crv", "kty", "x", "y"])
    require_equal("the keys that the directory gives for an origin that is not registered", list(directory.public_keys_of_this_issuer("https://nine.example")), [])
    require_equal("the number of registered issuers", directory.number_of_registered_issuers(), 2)
  # --- the composite application, with stubs around it
  calls_of_the_stubs: List[str] = []
  reports_of_unexpected_errors: List[BaseException] = []

  def make_a_stub_application(name: str, body_text: str = "") -> Callable[..., List[bytes]]:
    def stub_application(environ, start_response):
      calls_of_the_stubs.append(f"{name} {environ['REQUEST_METHOD']} {environ['PATH_INFO']}")
      start_response("200 OK", [("Content-Type", "text/plain"), ("Content-Length", str(len(body_text or name)))])
      return [(body_text or name).encode("utf-8")]
    return stub_application

  def the_stub_that_breaks(environ, start_response):
    raise RuntimeError("SECRET-MESSAGE-THAT-MUST-NOT-REACH-A-CLIENT")

  number_of_live_entries = [10]
  composite_clock = ManualClock(5000.0)
  with tempfile.TemporaryDirectory(prefix="airs_zkpr_c4_6_composite_") as directory_text:
    issuer_directory = SandboxIssuerKeyDirectoryInSqlite(Path(directory_text) / "issuers.sqlite")

    def make_the_composite(list_application: Callable[..., Any], reading_limit: int = 1000, writing_limit: int = 1000, slots: int = 4) -> ReferenceServiceWsgiApplication:
      return ReferenceServiceWsgiApplication(
        list_publisher_application=list_application, mark_publisher_application=make_a_stub_application("mark_app"), sandbox_issuer_key_directory=issuer_directory,
        describe_this_service=lambda: {"service": "stub"}, number_of_live_entries_in_all_agent_lists=lambda: number_of_live_entries[0], maximum_live_entries_in_all_agent_lists=10,
        counter_of_reading_requests=SlidingWindowCounterOfRequestsPerClientAddress(reading_limit, 60.0, composite_clock),
        counter_of_writing_requests=SlidingWindowCounterOfRequestsPerClientAddress(writing_limit, 60.0, composite_clock),
        bound_on_requests_in_flight=BoundOnRequestsBeingHandledAtTheSameMoment(slots), unexpected_error_reporter=reports_of_unexpected_errors.append, clock_returning_unix_seconds=composite_clock)

    def call(application: ReferenceServiceWsgiApplication, method: str, path: str, body_octets: bytes = b"", content_type: str = "application/json") -> Tuple[str, Dict[str, str], bytes]:
      environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "CONTENT_LENGTH": str(len(body_octets)) if body_octets else "", "CONTENT_TYPE": content_type, "wsgi.input": io.BytesIO(body_octets),
                 "REMOTE_ADDR": "127.0.0.1", "HTTP_X_REAL_IP": "198.51.100.9"}
      captured: Dict[str, Any] = {}

      def start_response(status, headers):
        captured["status"], captured["headers"] = status, dict(headers)

      body = b"".join(application(environ, start_response))
      return captured["status"], captured["headers"], body

    application = make_the_composite(make_a_stub_application("list_app"))
    routing_cases = (("GET", "/airs-zkpr/v1/lists", "list_app"), ("GET", "/airs-zkpr/v1/signed-roots", "list_app"), ("GET", "/airs-zkpr/v1/unknown-thing", "list_app"),
                     ("GET", "/airs-zkpr/v1/marks-lists", "mark_app"), ("POST", "/airs-zkpr/v1/marks", "mark_app"), ("POST", "/airs-zkpr/v1/mark-withdrawals", "mark_app"),
                     ("OPTIONS", "/airs-zkpr/v1/service-info", "list_app"), ("OPTIONS", "/airs-zkpr/v1/marks-lists", "mark_app"))
    for method, path, expected_application in routing_cases:
      calls_of_the_stubs.clear()
      status, _headers, body = call(application, method, path)
      require_equal(f"the answer for {method} {path}", (status, body), ("200 OK", expected_application.encode("utf-8")))
    status, _headers, body = call(application, "GET", "/somewhere/else")
    require_equal("an unknown path outside the API", (status, json.loads(body)["error"]), ("404 Not Found", "path_unknown"))
    status, headers, body = call(application, "GET", "/airs-zkpr/v1/service-info")
    require_equal("the service description of the composite", (status, json.loads(body), headers.get("Access-Control-Allow-Origin")), ("200 OK", {"service": "stub"}, "*"))
    status, headers, body = call(application, "POST", "/airs-zkpr/v1/service-info")
    require_equal("POST on the description", (status, headers.get("Allow")), ("405 Method Not Allowed", "GET"))
    calls_of_the_stubs.clear()
    number_of_live_entries[0] = 10
    status, _headers, body = call(application, "POST", "/airs-zkpr/v1/enrollments", b'{"a":1}')
    require_equal("an enrollment at the cap of the composite", (status, json.loads(body)["error"], calls_of_the_stubs), ("409 Conflict", "sandbox_is_full", []))
    number_of_live_entries[0] = 9
    status, _headers, body = call(application, "POST", "/airs-zkpr/v1/enrollments", b'{"a":1}')
    require_equal("an enrollment below the cap goes to the List Publisher's application", (status, calls_of_the_stubs), ("200 OK", ["list_app POST /airs-zkpr/v1/enrollments"]))
    # the error path: the message is hidden, the reporter gets the exception, the slot is freed
    breaking_application = make_the_composite(the_stub_that_breaks, slots=1)
    reports_of_unexpected_errors.clear()
    status, headers, body = call(breaking_application, "GET", "/airs-zkpr/v1/lists")
    require_equal("the answer to a request that made the application raise", (status, json.loads(body)["error"]), ("500 Internal Server Error", "internal_error"))
    require_that(b"SECRET-MESSAGE" not in body and b"Traceback" not in body, "the 500 answer shows the message of the exception or a trace", body.decode("utf-8", "replace"))
    require_equal("what the reporter received", [str(problem) for problem in reports_of_unexpected_errors], ["SECRET-MESSAGE-THAT-MUST-NOT-REACH-A-CLIENT"])
    status, _headers, _body = call(breaking_application, "GET", "/airs-zkpr/v1/service-info")
    require_equal("the next request after the one that failed (the single slot was freed)", status, "200 OK")
    # health is not counted
    strict_application = make_the_composite(make_a_stub_application("list_app"), reading_limit=0, writing_limit=0)
    status, _headers, body = call(strict_application, "GET", "/airs-zkpr/v1/lists")
    require_equal("a read when the reading limit is zero", (status, json.loads(body)["error"]), ("429 Too Many Requests", "too_many_requests"))
    status, _headers, _body = call(strict_application, "POST", "/airs-zkpr/sandbox/v1/issuer-keys", b"{}")
    require_equal("a write when the writing limit is zero", status, "429 Too Many Requests")
    status, _headers, body = call(strict_application, "GET", "/airs-zkpr/v1/health")
    require_equal("the health path when both limits are zero", (status, json.loads(body)["status"]), ("200 OK", "ok"))
  # --- the reporter of unexpected errors that the real service passes to its applications: the class of the error and the places in the code, never the message
  captured_error_output = io.StringIO()
  try:
    raise_an_error_whose_message_stands_for_a_part_of_a_request_in_the_test_of_the_error_reporter()
  except RuntimeError as problem_that_the_reporter_is_given:
    with contextlib.redirect_stderr(captured_error_output):
      runner_module.report_an_unexpected_error_on_the_error_output_without_its_message(problem_that_the_reporter_is_given)
  text_of_the_report = captured_error_output.getvalue()
  require_that(text_of_the_report.startswith("unexpected error RuntimeError at ") and "raise_an_error_whose_message_stands_for_a_part_of_a_request" in text_of_the_report,
               "the report does not name the class of the error and the place where it happened", text_of_the_report)
  require_that("PART-OF-A-REQUEST" not in text_of_the_report, "the report holds the message of the error", text_of_the_report)
  print("      counter (window, refusals not counted, bounded memory), address rules, bound, sandbox issuer directory, the composite (routing, cap, 500 that hides its message and frees its slot, health not counted)")
  print("      and the error reporter of the service (class and place, never the message) behave as designed")
  evidence["address_cases"] = len(address_cases)
  evidence["routing_cases"] = len(routing_cases)


# ==========================================================================================================================================================================
# Check 7: the nginx file that the builder wrote, in a real nginx in front of a real service

def check_7_a_real_nginx_with_the_generated_file_serves_the_landing_page_passes_the_api_and_replaces_a_forged_address(material: Material, evidence: Dict[str, Any]) -> None:
  """Everything that only a real nginx can show about the file that will be installed on the server: that it loads, that the landing page (a static file of the site) is not taken away by the
  location of the API, that both prefixes of the API reach the service for reads and for posts with the library's own clients, that a request body over the limit is refused by nginx itself, that
  the headers of the service's answers carry the HSTS header, and that a client cannot write its own X-Real-IP (the service gives every address its own allowance and believes that header)."""
  reads_allowed_per_minute_by_the_service = 40
  port_of_nginx = find_a_free_port_on_this_computer()
  port_of_the_service = find_a_free_port_on_this_computer()
  while port_of_the_service == port_of_nginx:
    port_of_the_service = find_a_free_port_on_this_computer()
  data_directory = material.scratch_directory / "data_of_the_service_behind_nginx"
  data_directory.mkdir(mode=0o700)
  service = start_a_service_process(material, "behind_nginx", data_directory,
                                    ("--number-of-demonstration-agents", "4", "--maximum-reading-requests-per-address-per-minute", str(reads_allowed_per_minute_by_the_service),
                                     "--maximum-writing-requests-per-address-per-minute", "1000"),
                                    port_that_the_service_must_take=port_of_the_service, public_base_url_that_the_service_is_told=f"http://127.0.0.1:{port_of_nginx}")
  nginx = start_a_real_nginx_in_front_of_a_service(material, "in_front_of_the_service", port_of_nginx, port_of_the_service)
  nginx_version_text = subprocess.run([nginx.program_path, "-v"], capture_output=True, text=True, timeout=60).stderr.strip()
  evidence["nginx"] = {"program": nginx.program_path, "version": nginx_version_text}

  # --- the landing page is a static file of the site: nginx serves it, the service never sees the request
  landing_page_octets_in_the_package = (material.site_directory / "public_html" / "airs-zkpr" / "index.html").read_bytes()
  for path_of_the_landing_page in ("/airs-zkpr/", "/airs-zkpr/index.html"):
    answer = send_one_http_request(material, nginx, "GET", path_of_the_landing_page)
    require_equal(f"status of {path_of_the_landing_page} through nginx", answer.status_code, 200)
    require_equal(f"the content of {path_of_the_landing_page} through nginx against the landing page in the package", answer.body_octets, landing_page_octets_in_the_package)
    require_that(answer.headers.get("content-type", "").startswith("text/html"), f"{path_of_the_landing_page} was not served as HTML", str(answer.headers))
  answer = send_one_http_request(material, nginx, "GET", "/airs-zkpr/no-such-path")
  require_equal("status of an unknown path below /airs-zkpr/ (nginx's own 404)", answer.status_code, 404)
  require_that(not answer.headers.get("content-type", "").startswith("application/json"), "an unknown path below /airs-zkpr/ was answered by the service, not by nginx", str(answer.headers))

  # --- the API: both prefixes reach the service, and its answers carry the header of the site
  health = send_one_http_request(material, nginx, "GET", "/airs-zkpr/v1/health")
  require_equal("status of the health path through nginx", health.status_code, 200)
  require_equal("status text of the health path through nginx", health.json_body()["status"], "ok")
  require_equal("the Strict-Transport-Security header of an answer of the service through nginx", health.headers.get("strict-transport-security"), "max-age=63072000; includeSubDomains; preload")
  description_through_nginx = read_the_description_of_the_service(material, nginx)
  require_equal("the description of the service through nginx against the description asked for directly", description_through_nginx, read_the_description_of_the_service(material, service))
  require_equal("the public base URL that the service describes against the address of nginx", description_through_nginx["public_base_url"], nginx.base_url)
  list_publisher_public_key = derive_public_key_hexadecimal_from_signing_seed_hexadecimal((data_directory / "list_publisher.key").read_text(encoding="ascii").strip())
  mark_publisher_public_key = derive_public_key_hexadecimal_from_signing_seed_hexadecimal((data_directory / "mark_publisher.key").read_text(encoding="ascii").strip())
  transport = TransportThatRecordsEveryExchangeAndAddsHeaders(material)
  list_client = ListPublisherHttpClient(nginx.base_url, [list_publisher_public_key], transport)
  mark_client = MarkPublisherHttpClient(nginx.base_url, [mark_publisher_public_key], transport)
  signed_root_record, _published_list_text = list_client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(NAME_OF_THE_AGENTS_LIST)
  require_equal("entry_count of the signed root fetched through nginx", signed_root_record["entry_count"], 4)
  audience_text = description_through_nginx["sandbox_registrar"]["audience_of_the_list_publisher"]
  agent = enroll_a_new_test_agent_through_the_public_interface(material, nginx, list_client, audience_text, name_for_messages="agent enrolled through nginx")
  require_equal("the position of the agent that enrolled through nginx (after the four demonstration agents)", agent.position, 4)
  private_key_pem_of_the_shop, public_jwk_of_the_shop = generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk()
  remember_a_value_that_must_never_leave_the_service(material, "issuer private key of the shop behind nginx", "".join(private_key_pem_of_the_shop.strip().splitlines()[1:-1]))
  registration = post_json_to_the_service(material, nginx, "/airs-zkpr/sandbox/v1/issuer-keys", {"issuer": ISSUER_ORIGIN_OF_THE_GATE_SHOP_A,
                                                                                                "public_key": {"kty": "EC", "crv": "P-256", "x": public_jwk_of_the_shop["x"], "y": public_jwk_of_the_shop["y"]}})
  require_equal("status of the registration of an issuer key through nginx (the second prefix of the API)", registration.status_code, 201)
  holder_secret = generate_fresh_canonical_secret_scalar()
  remember_a_value_that_must_never_leave_the_service(material, "secret of the holder of the mark posted through nginx", str(holder_secret))
  receipt = mark_client.post_mark(NAME_OF_THE_SMALL_BAD_MARKS_LIST, make_a_signed_bad_mark(private_key_pem_of_the_shop, ISSUER_ORIGIN_OF_THE_GATE_SHOP_A, holder_secret, 3,
                                                                                         date_text_of_the_day_that_is_this_many_days_from_today(1)))
  require_that(receipt.mark_was_new, "the Mark Publisher did not take a mark that was posted through nginx as new")
  print(f"      through nginx ({nginx_version_text}): the landing page is served as a static file, the unknown path gets nginx's 404, the description equals the one asked for directly, the library's clients "
        "read both publishers, an agent enrolled and a mark was posted (signed requests survive the proxy)")

  # --- a request body over the limit of nginx is refused by nginx itself; a small one reaches the service
  answer = send_one_http_request(material, nginx, "POST", "/airs-zkpr/v1/enrollments", {"Content-Type": "application/json"}, b"x" * 70000)
  require_equal("status of a request body of 70,000 octets through nginx (the limit is 64k)", answer.status_code, 413)
  require_that(answer.headers.get("content-type", "").startswith("text/html"), "the refusal of a large body was not the HTML page of nginx (the service answers in JSON)", str(answer.headers))
  answer = send_one_http_request(material, nginx, "POST", "/airs-zkpr/v1/enrollments", {"Content-Type": "application/json"}, b"{}")
  require_that(answer.headers.get("content-type", "").startswith("application/json") and "error" in answer.json_body(), "a small body did not reach the service", str(answer.headers))

  # --- a client cannot write its own address: the service counts per address and believes X-Real-IP, which nginx must replace by the address of the connection (here always 127.0.0.1)
  statuses_of_the_reads_with_forged_addresses: List[int] = []
  for number in range(reads_allowed_per_minute_by_the_service + 5):
    statuses_of_the_reads_with_forged_addresses.append(send_one_http_request(material, nginx, "GET", "/airs-zkpr/v1/lists", {"X-Real-IP": f"198.51.100.{number + 1}"}).status_code)
  require_that(429 in statuses_of_the_reads_with_forged_addresses,
               "no read was refused although more reads than the limit were made, each with another X-Real-IP: a header that a client writes gives every request an allowance of its own",
               str(statuses_of_the_reads_with_forged_addresses))
  index_of_the_first_refusal = statuses_of_the_reads_with_forged_addresses.index(429)
  require_that(index_of_the_first_refusal <= reads_allowed_per_minute_by_the_service, "the first refusal came after more reads than the limit", str(statuses_of_the_reads_with_forged_addresses))
  require_equal("the statuses of the reads before the first refusal", set(statuses_of_the_reads_with_forged_addresses[:index_of_the_first_refusal]), {200})
  require_equal("the statuses of the reads from the first refusal on", set(statuses_of_the_reads_with_forged_addresses[index_of_the_first_refusal:]), {429})
  print(f"      a body of 70,000 octets is refused by nginx (413, an HTML page), a small one reaches the service; {len(statuses_of_the_reads_with_forged_addresses)} reads with {len(statuses_of_the_reads_with_forged_addresses)} "
        f"different forged X-Real-IP values were counted against one address: refused from read {index_of_the_first_refusal + 1} on")
  serious_lines_of_the_error_log = [line for line in nginx.error_log_text().splitlines() if any(f"[{level}]" in line for level in ("emerg", "alert", "crit"))
                                    or ("[error]" in line and "client intended to send too large body" not in line)]
  require_that(not serious_lines_of_the_error_log, "the error log of nginx holds serious lines", " | ".join(serious_lines_of_the_error_log[:3]))
  evidence["index_of_the_first_refused_read_with_a_forged_address"] = index_of_the_first_refusal
  evidence["number_of_reads_with_a_forged_address"] = len(statuses_of_the_reads_with_forged_addresses)


# ==========================================================================================================================================================================
# Check 8: nothing that must stay secret leaves

def find_the_values_that_appear_in_octets(values_by_name: Mapping[str, bytes], octets: bytes) -> List[str]:
  found_names = []
  for name, value in values_by_name.items():
    if value and value in octets:
      found_names.append(name)
  return found_names


def list_the_places_where_the_service_could_have_left_a_value(material: Material) -> Dict[str, bytes]:
  """Every exchange (answers only: what the gate sent is the gate's own business), the standard output and error output of every service, every file of every data directory except the
  two seed files, which hold their own seed by design (a seed is looked for in the other places), and the error log and the standard error of every real nginx that the gate started (it
  sees the request lines and headers of everything that went through it)."""
  places: Dict[str, bytes] = {}
  for number, exchange in enumerate(material.recorded_exchanges):
    header_text = "\n".join(f"{name}: {value}" for name, value in exchange.response_headers.items())
    places[f"answer {number} to {exchange.method} {exchange.url}"] = header_text.encode("utf-8") + b"\n\n" + exchange.response_body_octets
  for service in material.running_services:
    places[f"standard output of service {service.label} ({service.port})"] = service.standard_output_path.read_bytes()
    places[f"standard error of service {service.label} ({service.port})"] = service.standard_error_path.read_bytes()
    for file_path in sorted(service.data_directory.iterdir()):
      if file_path.name.endswith(".key"):
        continue
      places[f"file {file_path.name} of the data directory of service {service.label} ({service.port})"] = file_path.read_bytes()
  for nginx in material.running_nginx:
    places[f"error log of the nginx on port {nginx.port}"] = nginx.error_log_path.read_bytes() if nginx.error_log_path.exists() else b""
    places[f"standard error of the nginx on port {nginx.port}"] = nginx.standard_error_path.read_bytes()
  return places


def check_8_nothing_that_must_stay_secret_leaves_the_service(material: Material, evidence: Dict[str, Any]) -> None:
  values = dict(material.values_that_must_never_leave_the_service)
  require_that(len(values) >= 20, "the gate recorded fewer values than expected that must never leave the service", str(len(values)))
  names_of_the_kinds = {"signing seed": [name for name in values if name.startswith("signing seed")], "access token": [name for name in values if "access token" in name],
                        "agent secret": [name for name in values if name.startswith("secret of")], "issuer private key": [name for name in values if name.startswith("issuer private key")]}
  for kind, names in names_of_the_kinds.items():
    require_that(len(names) >= 2, f"the gate recorded fewer than two values of the kind '{kind}'", str(names))
  places = list_the_places_where_the_service_could_have_left_a_value(material)
  seeds_of_every_data_directory: Dict[str, bytes] = {}
  for service in material.running_services:
    for seed_name in ("list_publisher.key", "mark_publisher.key"):
      seeds_of_every_data_directory[f"signing seed in {seed_name} of {service.data_directory.name}"] = (service.data_directory / seed_name).read_text(encoding="ascii").strip().encode("ascii")
  values_already_known = set(values.values())  # the seeds of the main service were recorded by check 1: one value is searched under one name
  values.update({name: seed for name, seed in seeds_of_every_data_directory.items() if seed not in values_already_known})
  leaks: List[str] = []
  for place_name, octets in places.items():
    for found_name in find_the_values_that_appear_in_octets(values, octets):
      leaks.append(f"{found_name} appears in {place_name}")
  require_that(not leaks, "something that must stay secret was found where the service could have left it", "; ".join(leaks[:5]) + (f" ... and {len(leaks) - 5} more" if len(leaks) > 5 else ""))
  print(f"      {len(values)} values (signing seeds, access tokens, agent secrets, issuer private keys) searched in {len(places)} places (answers, outputs, database files): none found")
  # the scanner finds each kind when it is planted (a scan that cannot find anything proves nothing)
  one_name_of_each_kind = {kind: names[0] for kind, names in names_of_the_kinds.items()}
  for kind, name in one_name_of_each_kind.items():
    planted_octets = b"harmless text before " + values[name] + b" and after"
    require_equal(f"the scanner on a place with a planted value of the kind '{kind}'", find_the_values_that_appear_in_octets(values, planted_octets), [name])
  require_equal("the scanner on a place that holds none of the values", find_the_values_that_appear_in_octets(values, b"nothing here"), [])
  with tempfile.TemporaryDirectory(prefix="airs_zkpr_c4_6_plant_") as plant_directory_text:
    planted_database = Path(plant_directory_text) / "planted.sqlite"
    connection = sqlite3.connect(str(planted_database))
    connection.execute("CREATE TABLE t (v TEXT)")
    connection.execute("INSERT INTO t VALUES (?)", (values[one_name_of_each_kind["access token"]].decode("ascii"),))
    connection.commit()
    connection.close()
    require_equal("the scanner on a SQLite file that holds a token in a row", find_the_values_that_appear_in_octets(values, planted_database.read_bytes()), [one_name_of_each_kind["access token"]])
  print("      the scanner finds a planted value of each of the four kinds, also inside a SQLite file, and finds nothing in a place that holds none")
  evidence["number_of_values_searched"] = len(values)
  evidence["number_of_places_searched"] = len(places)
  evidence["number_of_exchanges"] = len(material.recorded_exchanges)
  evidence["services_started_by_this_gate"] = [service.label for service in material.running_services]


# ==========================================================================================================================================================================
# Check 9: the files for the server (read as text; check 7 has run the nginx file in a real nginx)

def read_the_lines_of_a_server_file_that_are_not_comments_or_empty(path: Path) -> List[str]:
  return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip() and not line.strip().startswith("#")]


def split_the_directives_of_an_nginx_file_into_its_blocks(directives: List[str]) -> List[Tuple[str, List[str]]]:
  """[(the opening line of a block, the directives inside it)] for a file that holds only blocks that are not nested; anything else is a failure."""
  blocks: List[Tuple[str, List[str]]] = []
  open_block: Optional[Tuple[str, List[str]]] = None
  for directive in directives:
    if directive.endswith("{"):
      require_that(open_block is None, "the nginx file nests a block inside a block", directive)
      open_block = (directive, [])
    elif directive == "}":
      require_that(open_block is not None, "the nginx file closes a block that is not open")
      blocks.append(open_block)
      open_block = None
    else:
      require_that(open_block is not None, "the nginx file has a directive outside every block", directive)
      open_block[1].append(directive)
  require_that(open_block is None, "the nginx file leaves a block open")
  return blocks


def check_9_the_files_for_the_server_that_the_builder_writes_fit_the_service_and_the_server(material: Material, evidence: Dict[str, Any]) -> None:
  site = material.site_directory
  service_directory = site / package_builder.SERVICE_DIRECTORY_NAME_BELOW_THE_SITE
  package_directory_name = package_builder.PACKAGE_DIRECTORY_NAME
  # --- the package: a faithful copy of the source files, listed with their hashes
  manifest_document = json.loads((service_directory / "PACKAGE_MANIFEST.json").read_text(encoding="utf-8"))
  require_equal("the library version in the manifest", manifest_document["library_version"], material.build_result["library_version"])
  files_on_disk = sorted(path.relative_to(service_directory).as_posix() for path in service_directory.rglob("*")
                         if path.is_file() and path.name not in ("PACKAGE_MANIFEST.json", "README.md"))
  require_equal("the files of the package against the files that its manifest lists", files_on_disk, sorted(manifest_document["sha256_of_every_file"]))
  for relative_path_text, hash_in_the_manifest in manifest_document["sha256_of_every_file"].items():
    require_equal(f"SHA-256 of {relative_path_text} in the package against the manifest", hashlib.sha256((service_directory / relative_path_text).read_bytes()).hexdigest(), hash_in_the_manifest)
    require_equal(f"SHA-256 of {relative_path_text} in the package against the source file", hashlib.sha256((PROJECT_ROOT / relative_path_text).read_bytes()).hexdigest(), hash_in_the_manifest)
  require_that((service_directory / "python" / package_directory_name / "__init__.py").is_file(), "the package has no python/<package>/__init__.py")
  require_that((service_directory / "spec" / "protocol_conventions.json").is_file(), "the package has no spec/protocol_conventions.json (the library looks for spec/ next to python/)")
  require_that(not any(part == "__pycache__" for path in service_directory.rglob("*") for part in path.parts), "the package holds a __pycache__ directory")
  evidence["number_of_files_in_the_package"] = len(files_on_disk)
  # --- the nginx file: one location block for each prefix of the paths that the service answers, and none that covers the landing page (check 7 showed it in a real nginx; this is the text)
  nginx_directives = read_the_lines_of_a_server_file_that_are_not_comments_or_empty(site / "nginx" / "airs-zkpr.conf")
  port_of_the_service = package_builder.PORT_OF_THE_SERVICE_ON_THE_SERVER
  require_that(8300 <= port_of_the_service <= 8399, "the port of the service is outside the range 8300-8399 that the port registry reserves for rep-u-tation.com", str(port_of_the_service))
  require_equal("the API path prefix of the List Publisher, of the Mark Publisher and of the reference service",
                sorted({list_publisher_wsgi_application.API_PATH_PREFIX, mark_publisher_wsgi_application.API_PATH_PREFIX, service_application_module.API_PATH_PREFIX}),
                [service_application_module.API_PATH_PREFIX])
  prefixes_of_the_paths_of_the_service = (service_application_module.API_PATH_PREFIX + "/", service_application_module.SANDBOX_API_PATH_PREFIX + "/")
  require_equal("the prefixes that the builder sends to the service against the prefixes of the paths that the service answers",
                tuple(package_builder.PATHS_BELOW_THE_ORIGIN_THAT_NGINX_SENDS_TO_THE_SERVICE), prefixes_of_the_paths_of_the_service)
  paths_that_the_service_answers = [service_application_module.PATH_OF_THE_SERVICE_DESCRIPTION, service_application_module.PATH_OF_THE_HEALTH_REPORT,
                                    service_application_module.PATH_OF_THE_ENROLLMENT_OF_THE_LIST_PUBLISHER, service_application_module.PATH_OF_THE_ISSUER_KEY_REGISTRATION,
                                    *mark_publisher_wsgi_application.MARKS_PATHS,
                                    *(list_publisher_wsgi_application.API_PATH_PREFIX + "/" + name for name in ("lists", "signed-roots", "published-list", "log"))]
  for path_that_the_service_answers in paths_that_the_service_answers:
    require_that(any(path_that_the_service_answers.startswith(prefix) for prefix in prefixes_of_the_paths_of_the_service),
                 f"the path {path_that_the_service_answers} of the service is below no location of the nginx file")
  for path_of_the_landing_page in ("/airs-zkpr/", "/airs-zkpr/index.html"):
    require_that(not any(path_of_the_landing_page.startswith(prefix) for prefix in prefixes_of_the_paths_of_the_service),
                 f"a location of the nginx file covers {path_of_the_landing_page}, so the landing page would go to the service (which answers 404) and not be served as a file")
  blocks_of_the_nginx_file = split_the_directives_of_an_nginx_file_into_its_blocks(nginx_directives)
  require_equal("the location blocks of the nginx file", [opening_line for opening_line, _body in blocks_of_the_nginx_file], [f"location ^~ {prefix} {{" for prefix in prefixes_of_the_paths_of_the_service])
  require_equal("the directives of the second location block against those of the first", blocks_of_the_nginx_file[1][1], blocks_of_the_nginx_file[0][1])
  for opening_line, directives_of_the_block in blocks_of_the_nginx_file:
    for required_directive in (f"proxy_pass http://127.0.0.1:{port_of_the_service};", "proxy_set_header X-Real-IP $remote_addr;", "client_max_body_size 64k;",
                               'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;'):
      require_that(required_directive in directives_of_the_block, f"the block '{opening_line}' of the nginx file lacks the directive: {required_directive}", str(directives_of_the_block))
    require_that(not any("x-forwarded-for" in directive.lower() or "x_forwarded_for" in directive.lower() for directive in directives_of_the_block),
                 "the nginx file passes X-Forwarded-For on (the service believes only X-Real-IP, which nginx overwrites)", str(directives_of_the_block))
    require_that(not any(directive.lower().startswith("proxy_set_header x-real-ip") and "$remote_addr" not in directive for directive in directives_of_the_block),
                 "the nginx file sets X-Real-IP to something other than the address of the connection")
  # --- the system service: its command line is accepted by the service's own parser and its paths exist in the package
  unit_lines = [line.strip() for line in (site / "server-config" / "systemd" / package_builder.FILE_NAME_OF_THE_SYSTEM_SERVICE).read_text(encoding="utf-8").splitlines()]
  exec_start_lines = [line for line in unit_lines if line.startswith("ExecStart=")]
  require_equal("number of ExecStart lines in the system service", len(exec_start_lines), 1)
  tokens_of_the_command = shlex.split(exec_start_lines[0][len("ExecStart="):])
  require_equal("the interpreter, -m and the module in the command of the system service", tokens_of_the_command[:3],
                [package_builder.PYTHON_INTERPRETER_ON_THE_SERVER, "-m", "airs_zero_knowledge_privacy_recipes.reference_service.run_the_reference_service"])
  try:
    arguments_of_the_command = runner_module.make_the_command_line_parser().parse_args(tokens_of_the_command[3:])
  except SystemExit:  # argparse reports a command line that it does not accept by printing its usage and exiting
    raise AssertionError("the command line of the system service is not accepted by the argument parser of the service: " + " ".join(tokens_of_the_command[3:])) from None
  require_equal("data directory in the command of the system service", arguments_of_the_command.data_directory, package_builder.DATA_DIRECTORY_ON_THE_SERVER)
  require_equal("public base URL in the command of the system service", arguments_of_the_command.public_base_url, package_builder.PUBLIC_BASE_URL_OF_THE_SERVICE)
  require_equal("host in the command of the system service", arguments_of_the_command.host, "127.0.0.1")
  require_equal("port in the command of the system service against the port of the nginx file", arguments_of_the_command.port, port_of_the_service)
  site_on_the_server = package_builder.DIRECTORY_OF_THE_SITE_ON_THE_SERVER
  require_that(not (arguments_of_the_command.data_directory.rstrip("/") + "/").startswith(site_on_the_server.rstrip("/") + "/"),
               "the data directory is inside the site directory, which every deployment replaces", arguments_of_the_command.data_directory)
  environment_of_the_unit = dict(line[len("Environment="):].split("=", 1) for line in unit_lines if line.startswith("Environment="))
  python_path_below_the_site = Path(environment_of_the_unit["PYTHONPATH"]).relative_to(site_on_the_server)
  require_that((site / python_path_below_the_site / package_directory_name / "__init__.py").is_file(), "PYTHONPATH of the system service does not lead to the package", str(python_path_below_the_site))
  require_that((site / python_path_below_the_site.parent / "spec" / "protocol_conventions.json").is_file(), "spec/ is not next to the python directory that PYTHONPATH names")
  working_directory_below_the_site = [line[len("WorkingDirectory="):] for line in unit_lines if line.startswith("WorkingDirectory=")]
  require_equal("number of WorkingDirectory lines", len(working_directory_below_the_site), 1)
  require_that((site / Path(working_directory_below_the_site[0]).relative_to(site_on_the_server)).is_dir(), "the working directory of the system service does not exist in the package", working_directory_below_the_site[0])
  for required_line in ("Restart=always", "NoNewPrivileges=true", "PrivateTmp=true", "ProtectSystem=full", "User=aura", "Group=aura"):
    require_that(required_line in unit_lines, f"the system service lacks the line {required_line}")
  # --- the landing page tells a developer the truth about what this is
  landing_page_text = (site / "public_html" / "airs-zkpr" / "index.html").read_text(encoding="utf-8")
  for required_text in ("This is a sandbox for developers", "/airs-zkpr/v1/service-info", "/airs-zkpr/sandbox/v1/issuer-keys", package_builder.PUBLIC_BASE_URL_OF_THE_SERVICE):
    require_that(required_text in landing_page_text, f"the landing page lacks: {required_text}")
  print(f"      the package is a faithful copy ({len(files_on_disk)} files, each with its hash); nginx passes only X-Real-IP (the connection's address) to port {port_of_the_service} with a body limit; the command line of the")
  print("      system service is accepted by the service's own parser, names the same port, keeps its data outside the site directory, and its paths exist in the package; the landing page says it is a sandbox")
  # --- the builder refuses what it must refuse (each case is first shown to build when nothing is wrong with the source tree)
  with tempfile.TemporaryDirectory(prefix="airs_zkpr_c4_6_builder_") as directory_text:
    scratch = Path(directory_text)
    source_copy = scratch / "source"
    (source_copy / "python").mkdir(parents=True)
    shutil.copytree(PROJECT_ROOT / "python" / package_directory_name, source_copy / "python" / package_directory_name, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(PROJECT_ROOT / "spec", source_copy / "spec")
    control_site = scratch / "control_site"
    control_site.mkdir()
    package_builder.build_the_files_of_the_reference_service_below(control_site, source_copy)  # control: a copy of the source tree builds
    package_file_for_the_refusals = source_copy / "python" / package_directory_name / "file_added_for_a_refusal_of_the_builder.py"
    link_site = scratch / "link_site"
    link_site.mkdir()
    os.symlink(source_copy / "python" / package_directory_name / "__init__.py", package_file_for_the_refusals)
    try:
      package_builder.build_the_files_of_the_reference_service_below(link_site, source_copy)
      raise AssertionError("the builder took a symbolic link into the package")
    except package_builder.ReferenceServicePackageBuildRefused as refusal:
      require_that("symbolic link" in str(refusal), "the builder refused a symbolic link but did not say so", str(refusal))
    package_file_for_the_refusals.unlink()
    secret_site = scratch / "secret_site"
    secret_site.mkdir()
    text_that_looks_like_a_token_of_a_code_host = "gh" + "p_" + "a" * 36  # assembled here so that this file holds no complete match itself
    package_file_for_the_refusals.write_text("# " + text_that_looks_like_a_token_of_a_code_host + "\n", encoding="utf-8")
    try:
      package_builder.build_the_files_of_the_reference_service_below(secret_site, source_copy)
      raise AssertionError("the builder put a file with a token-like text into the package")
    except package_builder.ReferenceServicePackageBuildRefused as refusal:
      require_that("github_token_prefix" in str(refusal), "the builder refused the token-like text but did not name the rule", str(refusal))
      require_that(text_that_looks_like_a_token_of_a_code_host not in str(refusal), "the refusal of the builder repeats the token-like text")
    require_that(not (secret_site / package_builder.SERVICE_DIRECTORY_NAME_BELOW_THE_SITE).exists(), "the builder left the package behind after it refused a secret")
  print("      the builder refuses a symbolic link in the package and a token-like text in a package file (and names the rule without repeating the text), and leaves no package behind")


# The checks in their order, each as (description, function(evidence, material)); the gate runs them in this order, and tools/mutation_checks_of_the_phase_4_gates.py runs them against
# deliberately broken copies of the service and of the libraries.
CHECKS = [
  ("the service starts as a real process under Python 3.9 from the deployment package, enrolls and publishes its 128 demonstration agents (recomputed here from the published phrase), describes itself "
   "with the keys of its seeds, and keeps its data directory owner-only",
   lambda evidence, material: check_1_the_service_starts_from_an_empty_directory_and_describes_itself(material, evidence)),
  ("a test agent enrolls with a sandbox token and the signed root covers it; each refusal arrives with its status and reason (identifier twice, commitment twice, tier declared, token of another key, "
   "another audience, unknown list, malformed and zero commitment, no signature, replay)",
   lambda evidence, material: check_2_a_test_agent_enrolls_and_each_refusal_comes_with_its_status_and_reason(material, evidence)),
  ("issuer keys are first come first served with a status for every kind of malformed input, and marks and a withdrawal go through the library's client with the refusals of the Mark Publisher",
   lambda evidence, material: check_3_issuer_keys_are_first_come_first_served_and_marks_go_through_the_libraries_client(material, evidence)),
  ("SIGTERM ends the process with exit status 0 and STOPPED; a restart on the same data directory enrolls nobody again and keeps the keys, the lists, the log, the marks and the issuer keys",
   lambda evidence, material: check_4_a_restart_on_the_same_data_directory_keeps_everything_and_enrolls_nobody_again(material, evidence)),
  ("small limits are met with 429 (Retry-After) per address for reads and for writes, the health path is not counted, an unusable X-Real-IP counts against the connection, the entry cap answers 409, "
   "two stalled requests make the service answer 503 and it recovers",
   lambda evidence, material: check_5_the_limits_answer_with_their_status_and_leave_other_addresses_and_the_health_path_alone(material, evidence)),
  ("the counter, the address rules, the bound, the sandbox issuer directory and the composite application, alone, with stubs around the composite",
   lambda evidence, material: check_6_the_counter_the_address_rules_the_bound_the_issuer_directory_and_the_composite_alone(material, evidence)),
  ("the nginx file that the builder wrote, loaded into a real nginx in front of a real service: the landing page is served as a file, both prefixes of the API reach the service for the library's clients "
   "(an enrollment and a mark are posted), a body over the limit is refused by nginx, and a forged X-Real-IP gives no allowance of its own",
   lambda evidence, material: check_7_a_real_nginx_with_the_generated_file_serves_the_landing_page_passes_the_api_and_replaces_a_forged_address(material, evidence)),
  ("no signing seed, access token, agent secret or issuer private key is in any answer, any output, any nginx log or any database file; the scanner finds each kind when planted",
   lambda evidence, material: check_8_nothing_that_must_stay_secret_leaves_the_service(material, evidence)),
  ("the files for the server that the builder writes fit the service and the server: the package is a faithful copy with its hashes, the nginx blocks cover the paths of the service and not the landing "
   "page, the command line of the system service is accepted by the service's own parser with the port of nginx and a data directory outside the site, and the builder refuses a symbolic link and a "
   "token-like text",
   lambda evidence, material: check_9_the_files_for_the_server_that_the_builder_writes_fit_the_service_and_the_server(material, evidence))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("the list of checks and NUMBER_OF_CHECKS disagree")


def main() -> None:
  started = time.monotonic()
  evidence: Dict[str, Any] = {"checks": {}}
  material = build_shared_material()
  for check_index, (description, check) in enumerate(CHECKS, start=1):
    print_check_banner(check_index, NUMBER_OF_CHECKS, description)
    evidence_of_this_check: Dict[str, Any] = {}
    check_started = time.monotonic()
    check(evidence_of_this_check, material)
    evidence_of_this_check["seconds"] = round(time.monotonic() - check_started, 1)
    evidence["checks"][str(check_index)] = evidence_of_this_check
    print(f"      PASS ({evidence_of_this_check['seconds']} s)")
  evidence["seconds_whole_gate"] = round(time.monotonic() - started, 1)
  toolchain.write_evidence_json("phase_c4_6_reference_service", evidence)
  print(f"      whole gate {evidence['seconds_whole_gate']} s")
  print("\n=== ALL PHASE 4 REFERENCE-SERVICE (C4.6) CHECKS PASS ===")


if __name__ == "__main__":
  main()
