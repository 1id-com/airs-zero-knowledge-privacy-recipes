"""Helpers of gate C8.4 (the JavaScript library in a browser). Development tool, not part of the released library.

What they do: find a Chromium, work out WHICH files a page of the test needs (the closure of the relative imports of the modules it loads), start the server
(tools/browser/node_server_that_serves_a_list_of_files_and_records_every_request.mjs) and Chromium (headless, a new empty profile, no name resolution except 127.0.0.1), wait for the ONE result that
the page posts, and end both processes whatever happens. The gate (gates/gate_c8_4_*.py) holds the checks; the mutation definitions hold the defects that it must see.

Everything that is started or made here is written down in the module (the session of each process, each temporary folder, each port), so that the gate can prove at its end, by looking at the
machine and not at its own records, that nothing is left behind (`find_what_is_left_behind_by_the_browser_test`).
"""
from __future__ import annotations

import atexit
import ctypes
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FOLDER_OF_THE_BROWSER_TEST_TOOLS = PROJECT_ROOT / "tools" / "browser"
PATH_OF_THE_SERVER = FOLDER_OF_THE_BROWSER_TEST_TOOLS / "node_server_that_serves_a_list_of_files_and_records_every_request.mjs"
URL_PATH_OF_THE_PAGE = "/tools/browser/page_that_runs_the_library_in_a_browser.html"
# the number of this process is in the prefix: a second gate run on the same machine (the mutation runs may be parallel) never counts the folders and processes of this run as its own leftovers
PREFIX_OF_THE_NAMES_OF_THE_TEMPORARY_FOLDERS = f"airs_zkpr_browser_test_{os.getpid()}_"
NAMES_OF_THE_CHROMIUM_PROGRAMS_TO_TRY = ("chromium-browser", "chromium", "google-chrome-stable", "google-chrome")
ENVIRONMENT_VARIABLE_THAT_NAMES_THE_CHROMIUM_PROGRAM = "AIRS_ZKPR_CHROMIUM"
# Extra command-line flags for Chromium, separated by spaces. Nothing is added unless the environment says so. The workflow of the CI sets `--no-sandbox` for its browser job: the hosted
# runners of GitHub (Ubuntu 24.04) do not let Chromium start its own sandbox, and the runner is a disposable machine on which the browser opens only the page of this gate, served from 127.0.0.1.
ENVIRONMENT_VARIABLE_THAT_HOLDS_EXTRA_FLAGS_FOR_CHROMIUM = "AIRS_ZKPR_CHROMIUM_EXTRA_FLAGS"
SECONDS_THE_SERVER_LIVES_AT_MOST = 1500
SECONDS_TO_WAIT_FOR_A_PROCESS_GROUP_TO_BE_GONE = 20

# What a module can say about another module. A computed specifier cannot be followed, so the scan names it and the gate refuses it.
PATTERN_OF_A_STATIC_IMPORT_OR_RE_EXPORT = re.compile(r"""(?:^|[;\s}])(?:import|export)\s*(?:[\w*${}\s,]*?\s*from\s*)?["']([^"']+)["']""")
PATTERN_OF_A_DYNAMIC_IMPORT_WITH_A_LITERAL = re.compile(r"""\bimport\s*\(\s*["']([^"']+)["']\s*\)""")
PATTERN_OF_A_DYNAMIC_IMPORT_WITH_ANYTHING_ELSE = re.compile(r"""\bimport\s*\(\s*(?!["'])""")

# What this module has started and made, for the proof that nothing is left behind.
SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE: List[int] = []
TEMPORARY_FOLDERS_MADE_BY_THIS_MODULE: List[Path] = []
PORTS_OF_THE_SERVERS_STARTED_BY_THIS_MODULE: List[int] = []


def make_the_child_die_when_this_python_process_dies() -> None:
  """Runs in the child between fork and exec (preexec_fn): PR_SET_PDEATHSIG with SIGKILL, so that a gate that is killed (a hung mutation run) leaves neither a server nor a browser behind.
  The Chromium start script ends with `exec`, so the setting survives into the browser; the browser's own processes end when the browser process is gone."""
  libc = ctypes.CDLL(None)
  libc.prctl(1, int(signal.SIGKILL), 0, 0, 0)


class TheBrowserTestCannotRun(Exception):
  """A part of what the test needs is missing (no Chromium, no node, a file of the library tree absent); the gate reports it as a failure with this text, never as a pass."""


def find_the_chromium_program_or_none() -> Optional[str]:
  named_by_the_environment = os.environ.get(ENVIRONMENT_VARIABLE_THAT_NAMES_THE_CHROMIUM_PROGRAM)
  if named_by_the_environment:
    return named_by_the_environment if os.access(named_by_the_environment, os.X_OK) else None
  for program_name in NAMES_OF_THE_CHROMIUM_PROGRAMS_TO_TRY:
    found = shutil.which(program_name)
    if found:
      return found
  return None


def read_the_extra_flags_for_chromium_from_the_environment() -> List[str]:
  return os.environ.get(ENVIRONMENT_VARIABLE_THAT_HOLDS_EXTRA_FLAGS_FOR_CHROMIUM, "").split()


def ask_chromium_for_its_version(chromium_program: str) -> str:
  completed = subprocess.run([chromium_program, "--version"], capture_output=True, text=True, timeout=60, check=False)
  return completed.stdout.strip() or completed.stderr.strip()


def read_the_import_map_of_the_page() -> Dict[str, str]:
  page_text = (PROJECT_ROOT / URL_PATH_OF_THE_PAGE.lstrip("/")).read_text(encoding="utf-8")
  found = re.search(r'<script type="importmap">(.*?)</script>', page_text, flags=re.DOTALL)
  if found is None:
    raise TheBrowserTestCannotRun("the page has no import map")
  return json.loads(found.group(1))["imports"]


def scan_the_specifiers_of_one_javascript_module(module_text: str) -> Tuple[List[str], int]:
  """Returns (the literal specifiers it imports or re-exports, the number of dynamic imports whose specifier is not a literal)."""
  literal_specifiers = PATTERN_OF_A_STATIC_IMPORT_OR_RE_EXPORT.findall(module_text) + PATTERN_OF_A_DYNAMIC_IMPORT_WITH_A_LITERAL.findall(module_text)
  return literal_specifiers, len(PATTERN_OF_A_DYNAMIC_IMPORT_WITH_ANYTHING_ELSE.findall(module_text))


def normalise_a_path_without_following_symbolic_links(path: object) -> Path:
  """`..` and `.` are taken out, symbolic links are NOT followed: the private copy of the project that the mutation checks make links node_modules, vectors and parameters to the real folders, and a file there
  must keep its place below the root of the copy (Path.resolve() would put it outside, and the URL path of the file could not be made)."""
  return Path(os.path.normpath(os.path.abspath(path)))


def collect_the_files_that_the_modules_load_through_relative_imports_and_the_import_map(
    entry_files: Iterable[Path], import_map: Dict[str, str]) -> Tuple[List[Path], List[str], List[str]]:
  """Follows the imports from the entry modules. Returns (the files of the closure, the specifiers that neither are relative nor are in the import map, the modules that hold a computed dynamic import)."""
  files_found: Dict[Path, None] = {}
  specifiers_nobody_resolves: List[str] = []
  modules_with_computed_imports: List[str] = []
  queue: List[Path] = [normalise_a_path_without_following_symbolic_links(entry) for entry in entry_files]
  while queue:
    module_path = queue.pop()
    if module_path in files_found:
      continue
    if not module_path.is_file():
      raise TheBrowserTestCannotRun(f"{module_path}: a module that is imported is not a file")
    files_found[module_path] = None
    if module_path.suffix not in (".mjs", ".js"):
      continue
    specifiers, number_of_computed_imports = scan_the_specifiers_of_one_javascript_module(module_path.read_text(encoding="utf-8"))
    if number_of_computed_imports:
      modules_with_computed_imports.append(str(module_path.relative_to(PROJECT_ROOT)))
    for specifier in specifiers:
      if specifier.startswith("."):
        queue.append(normalise_a_path_without_following_symbolic_links(module_path.parent / specifier))
      elif specifier in import_map:
        queue.append(normalise_a_path_without_following_symbolic_links(PROJECT_ROOT / import_map[specifier].lstrip("/")))
      elif specifier.startswith("/"):
        queue.append(normalise_a_path_without_following_symbolic_links(PROJECT_ROOT / specifier.lstrip("/")))
      else:
        specifiers_nobody_resolves.append(f"{module_path.relative_to(PROJECT_ROOT)}: {specifier}")
  return sorted(files_found), sorted(set(specifiers_nobody_resolves)), sorted(set(modules_with_computed_imports))


def url_path_of_a_file_of_the_project(file_path: Path) -> str:
  return "/" + str(normalise_a_path_without_following_symbolic_links(file_path).relative_to(PROJECT_ROOT))


def write_a_json_file(path: Path, document: object) -> None:
  path.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def make_a_temporary_folder_that_the_proof_of_no_leftovers_knows_about() -> Path:
  folder = Path(tempfile.mkdtemp(prefix=PREFIX_OF_THE_NAMES_OF_THE_TEMPORARY_FOLDERS))
  TEMPORARY_FOLDERS_MADE_BY_THIS_MODULE.append(folder)
  return folder


def read_the_session_number_and_state_of_a_process(process_number: int) -> Optional[Tuple[int, str]]:
  """(session number, state letter) of a process, read from /proc; None when the process does not exist. The command name in the file may hold spaces and brackets, so the file is cut at its last bracket."""
  try:
    text = Path(f"/proc/{process_number}/stat").read_text(encoding="utf-8", errors="replace")
  except OSError:
    return None
  fields_after_the_command_name = text[text.rindex(")") + 2:].split()
  return int(fields_after_the_command_name[3]), fields_after_the_command_name[0]


def list_the_processes_that_are_alive_in_the_sessions_or_hold_the_text(session_numbers: Iterable[int], text_in_the_command_line: str) -> List[int]:
  """The numbers of the processes (zombies, which only wait to be counted by their parent, are not alive) that belong to one of the sessions OR have the text in their command line."""
  sessions = set(session_numbers)
  found: List[int] = []
  for entry in Path("/proc").iterdir():
    if not entry.name.isdigit() or int(entry.name) == os.getpid():
      continue
    session_and_state = read_the_session_number_and_state_of_a_process(int(entry.name))
    if session_and_state is None or session_and_state[1] == "Z":
      continue
    try:
      command_line = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
    except OSError:
      command_line = ""
    if session_and_state[0] in sessions or text_in_the_command_line in command_line:
      found.append(int(entry.name))
  return sorted(found)


def a_port_accepts_connections(port: int) -> bool:
  with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
    probe.settimeout(2)
    return probe.connect_ex(("127.0.0.1", port)) == 0


def find_what_is_left_behind_by_the_browser_test() -> Dict[str, List]:
  """Looks at the machine: processes of the sessions that this module started (or with the prefix of its folders in their command line), the temporary folders it made (and any folder with its prefix), the ports of its servers."""
  temporary_folders_with_the_prefix = sorted(str(path) for path in Path(tempfile.gettempdir()).glob(PREFIX_OF_THE_NAMES_OF_THE_TEMPORARY_FOLDERS + "*"))
  return {
    "processes_still_alive": list_the_processes_that_are_alive_in_the_sessions_or_hold_the_text(SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE, PREFIX_OF_THE_NAMES_OF_THE_TEMPORARY_FOLDERS),
    "temporary_folders_still_there": sorted(set(temporary_folders_with_the_prefix) | {str(path) for path in TEMPORARY_FOLDERS_MADE_BY_THIS_MODULE if path.exists()}),
    "ports_that_still_accept_connections": [port for port in PORTS_OF_THE_SERVERS_STARTED_BY_THIS_MODULE if a_port_accepts_connections(port)],
  }


def end_a_process_group_for_certain(process: subprocess.Popen) -> None:
  """SIGKILL to the whole group of the process (it was started as the leader of a new session), then wait until no process of that session is alive."""
  try:
    os.killpg(process.pid, signal.SIGKILL)
  except ProcessLookupError:
    pass
  try:
    process.wait(timeout=SECONDS_TO_WAIT_FOR_A_PROCESS_GROUP_TO_BE_GONE)
  except subprocess.TimeoutExpired:
    raise TheBrowserTestCannotRun(f"a process (number {process.pid}) did not end after SIGKILL")
  deadline = time.monotonic() + SECONDS_TO_WAIT_FOR_A_PROCESS_GROUP_TO_BE_GONE
  while time.monotonic() < deadline:
    if not list_the_processes_that_are_alive_in_the_sessions_or_hold_the_text([process.pid], "\0no process has this text in its command line\0"):
      return
    time.sleep(0.1)
  raise TheBrowserTestCannotRun(f"processes of the session {process.pid} are still alive after SIGKILL")


class ServerThatServesAListOfFilesAndRecordsEveryRequest:
  """The server of the gate as a context manager. `files_by_url_path` is the whole list: a path that is not in it does not exist for the server."""

  def __init__(self, files_by_url_path: Dict[str, Path], seconds_to_live: int = SECONDS_THE_SERVER_LIVES_AT_MOST, path_of_the_server_program: Optional[Path] = None) -> None:
    self.files_by_url_path = files_by_url_path
    self.seconds_to_live = seconds_to_live
    # another program than the server of the project is for the negative controls of gate C8.4 only: a copy of the server with one planted defect, to show that the gate refuses a server that has it
    self.path_of_the_server_program = PATH_OF_THE_SERVER if path_of_the_server_program is None else path_of_the_server_program
    self.port = 0
    self._work_folder: Optional[Path] = None
    self._process: Optional[subprocess.Popen] = None

  def __enter__(self) -> "ServerThatServesAListOfFilesAndRecordsEveryRequest":
    node_program = shutil.which("node")
    if node_program is None:
      raise TheBrowserTestCannotRun("node is not on the path")
    self._work_folder = make_a_temporary_folder_that_the_proof_of_no_leftovers_knows_about()
    write_a_json_file(self._work_folder / "allow_list.json", {"files": {url_path: str(file_path) for url_path, file_path in sorted(self.files_by_url_path.items())}})
    (self._work_folder / "requests.jsonl").write_text("", encoding="utf-8")
    self._process = subprocess.Popen(
      [node_program, str(self.path_of_the_server_program), "--allow-list", str(self._work_folder / "allow_list.json"), "--result-file", str(self._work_folder / "result.json"),
       "--request-log-file", str(self._work_folder / "requests.jsonl"), "--seconds-to-live", str(self.seconds_to_live)],
      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True, preexec_fn=make_the_child_die_when_this_python_process_dies)
    SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE.append(self._process.pid)
    first_line = self._process.stdout.readline().strip()
    if not first_line.startswith("LISTENING "):
      self.__exit__(None, None, None)
      raise TheBrowserTestCannotRun(f"the server did not start: {first_line!r}")
    self.port = int(first_line.split()[1])
    PORTS_OF_THE_SERVERS_STARTED_BY_THIS_MODULE.append(self.port)
    return self

  def __exit__(self, exception_type, exception, traceback) -> None:
    try:
      if self._process is not None:
        end_a_process_group_for_certain(self._process)
        for stream in (self._process.stdout, self._process.stderr):
          if stream is not None:
            stream.close()
    finally:
      if self._work_folder is not None:
        shutil.rmtree(self._work_folder, ignore_errors=False)

  def read_the_exit_status_or_none(self) -> Optional[int]:
    """None while the server is running; its exit status once it has ended by itself."""
    return self._process.poll()

  def read_the_result_text_or_none(self) -> Optional[str]:
    result_file = self._work_folder / "result.json"
    return result_file.read_text(encoding="utf-8") if result_file.exists() and result_file.stat().st_size > 0 else None

  def read_the_requests_that_the_server_has_answered(self) -> List[dict]:
    return [json.loads(line) for line in (self._work_folder / "requests.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]


class OnePageRun:
  """The outcome of one run of the page in one mode: the result document that the page posted (or None), the requests that the server saw, the output of Chromium, and whether the result did not come in time."""

  def __init__(self, mode: str, server_port: int, result: Optional[dict], result_text: Optional[str], requests: List[dict], seconds_taken: float, chromium_output_text: str, timed_out: bool,
               the_new_profile_folder_was_used_by_chromium: bool) -> None:
    self.mode = mode
    self.server_port = server_port
    self.result = result
    self.result_text = result_text
    self.requests = requests
    self.seconds_taken = seconds_taken
    self.chromium_output_text = chromium_output_text
    self.timed_out = timed_out
    # True when Chromium wrote its files into the new, empty profile folder that the test gave it: the proof that the browser ran in THAT profile and not in the profile of the person who runs the test
    self.the_new_profile_folder_was_used_by_chromium = the_new_profile_folder_was_used_by_chromium


def run_the_page_in_headless_chromium(mode: str, files_by_url_path: Dict[str, Path], seconds_the_page_may_take: float, chromium_program: str) -> OnePageRun:
  """Serves `files_by_url_path` (and only them) on 127.0.0.1, starts a headless Chromium on the page with ?mode=<mode>, waits for the one result, ends both processes and deletes the profile and the temporary files."""
  started_at = time.monotonic()
  chromium_process: Optional[subprocess.Popen] = None
  profile_folder: Optional[Path] = None
  with ServerThatServesAListOfFilesAndRecordsEveryRequest(files_by_url_path) as server:
    try:
      profile_folder = make_a_temporary_folder_that_the_proof_of_no_leftovers_knows_about()
      chromium_output_file = profile_folder / "chromium_output.txt"
      profile_that_is_new_and_empty = profile_folder / "profile"
      profile_that_is_new_and_empty.mkdir()
      with open(chromium_output_file, "wb") as chromium_output:
        chromium_process = subprocess.Popen(
          [chromium_program, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-extensions",
           "--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-service-autorun",
           # the browser can reach 127.0.0.1 and nothing else: every other name is unknown to it
           "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
           *read_the_extra_flags_for_chromium_from_the_environment(),
           f"--user-data-dir={profile_that_is_new_and_empty}", f"http://127.0.0.1:{server.port}{URL_PATH_OF_THE_PAGE}?mode={mode}"],
          stdout=chromium_output, stderr=subprocess.STDOUT, start_new_session=True, preexec_fn=make_the_child_die_when_this_python_process_dies)
        SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE.append(chromium_process.pid)
        deadline = time.monotonic() + seconds_the_page_may_take
        result_text = None
        while time.monotonic() < deadline:
          result_text = server.read_the_result_text_or_none()
          if result_text is not None:
            break
          if chromium_process.poll() is not None:
            result_text = server.read_the_result_text_or_none()
            break
          time.sleep(0.2)
      timed_out = result_text is None
      chromium_output_text = chromium_output_file.read_text(encoding="utf-8", errors="replace")[-2_000_000:]
      return OnePageRun(mode, server.port, None if result_text is None else json.loads(result_text), result_text, server.read_the_requests_that_the_server_has_answered(),
                        time.monotonic() - started_at, chromium_output_text, timed_out, any(profile_that_is_new_and_empty.iterdir()))
    finally:
      try:
        if chromium_process is not None:
          end_a_process_group_for_certain(chromium_process)
      finally:
        if profile_folder is not None:
          shutil.rmtree(profile_folder, ignore_errors=False)


def end_every_process_and_delete_every_folder_that_this_module_started_or_made_when_the_interpreter_ends() -> None:
  """A safety net for a gate that fails in the middle (the mutation runs end a gate with sys.exit at the first failed check): everything that the helpers started or made is ended and deleted at exit."""
  for session_number in SESSION_NUMBERS_OF_THE_PROCESSES_STARTED_BY_THIS_MODULE:
    try:
      os.killpg(session_number, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
      pass
  for folder in TEMPORARY_FOLDERS_MADE_BY_THIS_MODULE:
    shutil.rmtree(folder, ignore_errors=True)


atexit.register(end_every_process_and_delete_every_folder_that_this_module_started_or_made_when_the_interpreter_ends)
