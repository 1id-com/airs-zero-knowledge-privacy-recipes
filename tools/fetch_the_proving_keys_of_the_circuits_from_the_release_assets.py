"""Puts the proving files that the repository does not carry (the proving keys, `*.zkey`, and the witness calculators, `*.wasm`) into parameters/, taken from the assets of the
GitHub release, and checks every byte against the record that the repository carries for it (contract RC-10; DECISIONS F34, F46, F55, F60).

WHY THESE FILES ARE FETCHED AND NOT REBUILT. A proving key and its verification key are made together by one setup. A setup that is run again draws new randomness, so it makes a
DIFFERENT pair: proofs made with a rebuilt key do not verify against the verification key that this repository bundles, nor against the test vectors, and running the builder in a
checkout would replace the bundled verification key. So a user gets the SAME key that the repository's verification key and records belong to, and this tool refuses every byte whose
size and SHA-256 differ from the record (a key that is not the recorded one is never installed, however it came here).

Usage (from the project root):
  .venv312/bin/python tools/fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py                 fetch every proving file that is absent, check every one that is present
  ... --check                                                                                                 only check (no network): says which files are present, absent, wrong
  ... --only r8-invisible-reputation-16-marks [--only ...]                                                    only the named parameter directories
  ... --prepare-assets-directory DIRECTORY                                                                    (for the maintainer) copy the present, correct proving files to DIRECTORY
                                                                                                              under the names that the release assets must have, with a SHA256SUMS list
  ... --base-url URL                                                                                          another place that holds the assets (default: the release of this repository)
  ... --parameters-directory DIRECTORY                                                                        another parameters root (default: parameters/ of this project); it holds
                                                                                                              <parameter directory>/parameter_files_record.json beside the files
  ... --allow-an-insecure-test-server                                                                         lets --base-url be http://127.0.0.1... or http://localhost... (tests only)
The name of an asset is the file name that the record names (they are unique across the parameter directories; the tool refuses a set of records in which two differ in content).
Exit status: 0 every proving file named by the records is present and equals its record at the end; 1 some file is absent (with --check) or could not be fetched (no network, no such
asset: the release may not be published yet); 2 refused for a reason of integrity or of usage (a present file that is not the recorded one, a download that is not the recorded one,
an unusable argument): the message names the file and says what to do.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import re
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PARAMETERS_ROOT_DIRECTORY = PROJECT_ROOT / "parameters"
DEFAULT_BASE_URL_OF_THE_RELEASE_ASSETS = "https://github.com/1id-com/airs-zero-knowledge-privacy-recipes/releases/download/v0.1.0/"
# Which of the files that the records name a checkout of the repository carries is decided by release/release_manifest.json (the keys of R8 and Level B and the P-256 witness calculator are
# left out as too large) and, for the packages, by setup.py and package.json (they carry none). This tool does not know that list and does not need it: it takes every proving file that a
# record names and that is absent. Gate C8.6 keeps the manifest and the records in step.
SUFFIXES_OF_THE_FILES_THAT_ARE_FETCHED = (".zkey", ".wasm")
NAME_OF_THE_PARAMETER_RECORD_FILE = "parameter_files_record.json"
NAME_OF_THE_CHECKSUM_LIST_FILE = "SHA256SUMS"
NUMBER_OF_BYTES_READ_AT_A_TIME = 1024 * 1024
SECONDS_BEFORE_A_SILENT_CONNECTION_IS_GIVEN_UP = 60
STATE_OF_A_FILE_THAT_IS_NOT_THERE = "ABSENT"
STATE_OF_A_FILE_THAT_IS_THERE_AND_EQUALS_ITS_RECORD = "CORRECT"
STATE_OF_A_FILE_WITH_THE_WRONG_SIZE = "WRONG_SIZE"
STATE_OF_A_FILE_WITH_THE_WRONG_CONTENT = "WRONG_CONTENT"
EXIT_STATUS_EVERYTHING_IS_PRESENT_AND_CORRECT = 0
EXIT_STATUS_SOME_FILE_IS_ABSENT_OR_COULD_NOT_BE_FETCHED = 1
EXIT_STATUS_REFUSED = 2


class FetchRefused(Exception):
  """Raised for a reason of integrity or of usage; the message says what to do."""


@dataclass(frozen=True)
class ProvingFileNamedByARecord:
  parameters_directory_name: str
  file_name: str
  recorded_size_in_bytes: int
  recorded_sha256_hexadecimal: str
  path_in_the_parameters_root_directory: Path


def sha256_hexadecimal_of_a_file_read_in_pieces(path: Path) -> str:
  digest = hashlib.sha256()
  with path.open("rb") as stream:
    while True:
      piece = stream.read(NUMBER_OF_BYTES_READ_AT_A_TIME)
      if not piece:
        return digest.hexdigest()
      digest.update(piece)


def read_the_proving_files_that_the_records_name(parameters_root_directory: Path, names_of_the_directories_to_take: Optional[Sequence[str]]) -> List[ProvingFileNamedByARecord]:
  if not parameters_root_directory.is_dir():
    raise FetchRefused(f"the parameters directory {parameters_root_directory} does not exist")
  directories_with_a_record = sorted(path for path in parameters_root_directory.iterdir() if path.is_dir() and (path / NAME_OF_THE_PARAMETER_RECORD_FILE).is_file())
  if names_of_the_directories_to_take:
    known_names = {directory.name for directory in directories_with_a_record}
    for wanted_name in names_of_the_directories_to_take:
      if wanted_name not in known_names:
        raise FetchRefused(f"--only names '{wanted_name}', which is not a parameter directory with a record; the directories are: {', '.join(sorted(known_names))}")
    directories_with_a_record = [directory for directory in directories_with_a_record if directory.name in names_of_the_directories_to_take]
  if not directories_with_a_record:
    raise FetchRefused(f"no {NAME_OF_THE_PARAMETER_RECORD_FILE} was found under {parameters_root_directory}")
  entries: List[ProvingFileNamedByARecord] = []
  content_by_asset_name: Dict[str, tuple] = {}
  for directory in directories_with_a_record:
    record = json.loads((directory / NAME_OF_THE_PARAMETER_RECORD_FILE).read_text(encoding="utf-8"))
    hashes_by_file_name = record["installed_files_sha256"]
    sizes_by_file_name = record["installed_file_bytes"]
    for file_name in sorted(hashes_by_file_name):
      if not file_name.endswith(SUFFIXES_OF_THE_FILES_THAT_ARE_FETCHED):
        continue
      if Path(file_name).name != file_name or file_name.startswith("."):
        raise FetchRefused(f"{directory.name}: the record names '{file_name}', which is not a plain file name")
      recorded_hash = hashes_by_file_name[file_name]
      if not re.fullmatch(r"[0-9a-f]{64}", str(recorded_hash)):
        raise FetchRefused(f"{directory.name}: the record gives '{recorded_hash}' for {file_name}, which is not a SHA-256 in lower case hexadecimal")
      if file_name not in sizes_by_file_name or not isinstance(sizes_by_file_name[file_name], int) or sizes_by_file_name[file_name] <= 0:
        raise FetchRefused(f"{directory.name}: the record gives no usable size for {file_name}")
      content_of_this_name = (int(sizes_by_file_name[file_name]), recorded_hash)
      if file_name in content_by_asset_name and content_by_asset_name[file_name] != content_of_this_name:
        raise FetchRefused(f"two records name {file_name} with different content: an asset has one name, so this cannot be published")
      content_by_asset_name[file_name] = content_of_this_name
      entries.append(ProvingFileNamedByARecord(directory.name, file_name, int(sizes_by_file_name[file_name]), recorded_hash, directory / file_name))
  return entries


def find_out_the_state_of_one_proving_file(entry: ProvingFileNamedByARecord) -> str:
  if not entry.path_in_the_parameters_root_directory.is_file():
    return STATE_OF_A_FILE_THAT_IS_NOT_THERE
  if entry.path_in_the_parameters_root_directory.stat().st_size != entry.recorded_size_in_bytes:
    return STATE_OF_A_FILE_WITH_THE_WRONG_SIZE
  if sha256_hexadecimal_of_a_file_read_in_pieces(entry.path_in_the_parameters_root_directory) != entry.recorded_sha256_hexadecimal:
    return STATE_OF_A_FILE_WITH_THE_WRONG_CONTENT
  return STATE_OF_A_FILE_THAT_IS_THERE_AND_EQUALS_ITS_RECORD


def make_the_url_of_one_asset_or_refuse(base_url: str, file_name: str, allow_an_insecure_test_server: bool) -> str:
  parsed = urllib.parse.urlsplit(base_url)
  host_is_this_computer = parsed.hostname in ("127.0.0.1", "localhost")
  if parsed.scheme == "https":
    pass
  elif parsed.scheme == "http" and host_is_this_computer and allow_an_insecure_test_server:
    pass
  else:
    raise FetchRefused(f"the base URL '{base_url}' is refused: it must be https (http is accepted only for 127.0.0.1 or localhost together with --allow-an-insecure-test-server)")
  if parsed.username or parsed.password:
    raise FetchRefused("the base URL must not carry a user name or a password: no credential is ever sent")
  base_with_a_final_slash = base_url if base_url.endswith("/") else base_url + "/"
  return base_with_a_final_slash + urllib.parse.quote(file_name)


def fetch_one_proving_file_and_install_it_only_if_it_equals_its_record(entry: ProvingFileNamedByARecord, base_url: str, allow_an_insecure_test_server: bool) -> None:
  """Downloads to `<name>.part` beside the target, counts and hashes the bytes while they arrive, and moves the file into place ONLY when size and SHA-256 equal the record."""
  url = make_the_url_of_one_asset_or_refuse(base_url, entry.file_name, allow_an_insecure_test_server)
  target_path = entry.path_in_the_parameters_root_directory
  part_path = target_path.with_name(target_path.name + ".part")
  free_bytes = shutil.disk_usage(target_path.parent).free
  if free_bytes < entry.recorded_size_in_bytes + 64 * 1024 * 1024:
    raise FetchRefused(f"{entry.file_name}: {entry.recorded_size_in_bytes} bytes are needed and only {free_bytes} are free in {target_path.parent}")
  part_path.unlink(missing_ok=True)  # an earlier interrupted run: it is not resumed, because a resumed file would have to be trusted
  digest = hashlib.sha256()
  received_bytes = 0
  next_percentage_to_report = 25
  try:
    request = urllib.request.Request(url, headers={"User-Agent": "airs-zkpr-fetch-the-proving-keys/1"})  # no cookie, no authorisation header: nothing secret is sent
    with urllib.request.urlopen(request, timeout=SECONDS_BEFORE_A_SILENT_CONNECTION_IS_GIVEN_UP) as response, part_path.open("wb") as part_stream:
      while True:
        piece = response.read(NUMBER_OF_BYTES_READ_AT_A_TIME)
        if not piece:
          break
        received_bytes += len(piece)
        if received_bytes > entry.recorded_size_in_bytes:
          raise FetchRefused(f"{entry.file_name}: more than the recorded {entry.recorded_size_in_bytes} bytes arrived from {url}; nothing was installed")
        digest.update(piece)
        part_stream.write(piece)
        percentage_received = received_bytes * 100 // entry.recorded_size_in_bytes
        if percentage_received >= next_percentage_to_report:  # one line for each quarter, even when one piece crosses two of them
          print(f"  {entry.file_name}: {percentage_received}% ({received_bytes} of {entry.recorded_size_in_bytes} bytes)")
          next_percentage_to_report = (percentage_received // 25 + 1) * 25
    if received_bytes != entry.recorded_size_in_bytes:
      raise FetchRefused(f"{entry.file_name}: {received_bytes} bytes arrived from {url}, the record says {entry.recorded_size_in_bytes}; nothing was installed")
    if digest.hexdigest() != entry.recorded_sha256_hexadecimal:
      raise FetchRefused(f"{entry.file_name}: the SHA-256 of what arrived from {url} is {digest.hexdigest()}, the record says {entry.recorded_sha256_hexadecimal}; nothing was installed")
    part_path.replace(target_path)
  finally:
    part_path.unlink(missing_ok=True)  # after a successful replace there is nothing left to remove; after any failure no half file stays behind


def prepare_the_directory_of_assets_for_upload(entries: Sequence[ProvingFileNamedByARecord], destination_directory: Path) -> List[str]:
  """Copies each present and correct proving file to `destination_directory` under the name that its release asset must have, and writes SHA256SUMS. Refuses a used directory."""
  if destination_directory.exists() and any(destination_directory.iterdir()):
    raise FetchRefused(f"{destination_directory} exists and is not empty: this tool writes only into an empty or new directory")
  resolved_destination = destination_directory.resolve()
  for entry in entries:
    if resolved_destination == entry.path_in_the_parameters_root_directory.parent.resolve():
      raise FetchRefused("the assets directory must not be one of the parameter directories")
  state_by_file_name = {entry.file_name: find_out_the_state_of_one_proving_file(entry) for entry in entries}  # one read of each file: the Level B key is 1.2 GB
  missing_or_wrong = [name + " (" + state + ")" for name, state in sorted(state_by_file_name.items()) if state != STATE_OF_A_FILE_THAT_IS_THERE_AND_EQUALS_ITS_RECORD]
  if missing_or_wrong:
    raise FetchRefused("these files are not present and equal to their record, so there is nothing right to upload: " + ", ".join(missing_or_wrong))
  destination_directory.mkdir(parents=True, exist_ok=True)
  written_names: List[str] = []
  checksum_lines: List[str] = []
  for asset_name in sorted({entry.file_name for entry in entries}):
    entry = next(entry for entry in entries if entry.file_name == asset_name)
    shutil.copyfile(entry.path_in_the_parameters_root_directory, destination_directory / asset_name)
    checksum_lines.append(f"{entry.recorded_sha256_hexadecimal}  {asset_name}")
    written_names.append(asset_name)
  (destination_directory / NAME_OF_THE_CHECKSUM_LIST_FILE).write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
  return written_names


def main(arguments: Optional[Sequence[str]] = None) -> int:
  parser = argparse.ArgumentParser(description="Fetch (or check, or prepare for upload) the proving files that the release repository does not carry.")
  parser.add_argument("--check", action="store_true", help="only report the state of each proving file (no network)")
  parser.add_argument("--only", action="append", default=[], metavar="PARAMETER_DIRECTORY", help="take only this parameter directory (may be repeated)")
  parser.add_argument("--prepare-assets-directory", metavar="DIRECTORY", help="copy the present proving files to DIRECTORY under their asset names, with SHA256SUMS")
  parser.add_argument("--base-url", default=DEFAULT_BASE_URL_OF_THE_RELEASE_ASSETS, metavar="URL")
  parser.add_argument("--parameters-directory", default=str(DEFAULT_PARAMETERS_ROOT_DIRECTORY), metavar="DIRECTORY")
  parser.add_argument("--allow-an-insecure-test-server", action="store_true")
  parsed = parser.parse_args(arguments)
  try:
    entries = read_the_proving_files_that_the_records_name(Path(parsed.parameters_directory), parsed.only or None)
    if parsed.prepare_assets_directory:
      written_names = prepare_the_directory_of_assets_for_upload(entries, Path(parsed.prepare_assets_directory))
      print(f"{len(written_names)} assets and {NAME_OF_THE_CHECKSUM_LIST_FILE} written to {parsed.prepare_assets_directory}; upload them to the release as assets of exactly these names:")
      for name in written_names:
        print("  " + name)
      return EXIT_STATUS_EVERYTHING_IS_PRESENT_AND_CORRECT
    if not parsed.check:
      # An unusable base URL (not https, or a user name or password in it) is refused here, before any file is looked at and before any line that names the URL is printed: a password in
      # a URL is never echoed into a log, and nothing is fetched from an address that is refused. (Found while writing gate C8.6, by reading this loop: the refusal used to come after the
      # "FETCH ... from <URL>" line, which printed the whole URL, password included.)
      make_the_url_of_one_asset_or_refuse(parsed.base_url, "an_asset_name_used_only_to_test_the_address.zkey", parsed.allow_an_insecure_test_server)
    some_file_is_absent_or_could_not_be_fetched = False
    for entry in entries:
      state = find_out_the_state_of_one_proving_file(entry)
      if state in (STATE_OF_A_FILE_WITH_THE_WRONG_SIZE, STATE_OF_A_FILE_WITH_THE_WRONG_CONTENT):
        raise FetchRefused(f"{entry.parameters_directory_name}/{entry.file_name} is present but is not the recorded file ({state}); it is left as it is. Move it away "
                           "(it may be a key made by a local setup, which cannot match this repository's verification key) and run this again.")
      if state == STATE_OF_A_FILE_THAT_IS_THERE_AND_EQUALS_ITS_RECORD:
        print(f"OK      {entry.parameters_directory_name}/{entry.file_name} ({entry.recorded_size_in_bytes} bytes) equals its record")
        continue
      if parsed.check:
        print(f"ABSENT  {entry.parameters_directory_name}/{entry.file_name} ({entry.recorded_size_in_bytes} bytes)")
        some_file_is_absent_or_could_not_be_fetched = True
        continue
      print(f"FETCH   {entry.parameters_directory_name}/{entry.file_name} ({entry.recorded_size_in_bytes} bytes) from {parsed.base_url}")
      try:
        fetch_one_proving_file_and_install_it_only_if_it_equals_its_record(entry, parsed.base_url, parsed.allow_an_insecure_test_server)
      except urllib.error.HTTPError as error:
        print(f"FAILED  {entry.file_name}: the server answered {error.code} {error.reason} (is the release published, and is this asset uploaded to it?)")
        some_file_is_absent_or_could_not_be_fetched = True
        continue
      except (urllib.error.URLError, http.client.HTTPException, TimeoutError, ConnectionError, OSError) as error:
        print(f"FAILED  {entry.file_name}: {error}")
        some_file_is_absent_or_could_not_be_fetched = True
        continue
      print(f"OK      {entry.parameters_directory_name}/{entry.file_name} installed (size and SHA-256 equal the record)")
    return EXIT_STATUS_SOME_FILE_IS_ABSENT_OR_COULD_NOT_BE_FETCHED if some_file_is_absent_or_could_not_be_fetched else EXIT_STATUS_EVERYTHING_IS_PRESENT_AND_CORRECT
  except FetchRefused as refusal:
    print("REFUSED: " + str(refusal))
    return EXIT_STATUS_REFUSED


if __name__ == "__main__":
  sys.exit(main())
