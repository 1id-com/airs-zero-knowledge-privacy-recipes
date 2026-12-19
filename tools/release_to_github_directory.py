"""Copies the files named by release/release_manifest.json from this master source tree into the release directory (a separate git repository
that the human publishes). It is deliberately small and paranoid.

What it does NOT do, ever: run git (this file imports no subprocess module), commit, push, contact a network, write inside the destination's
.git directory, write or delete the destination paths the manifest lists as owned by the human (README.md), or touch any destination file
that it did not itself copy (a "ledger" in this master tree records the SHA-256 of every file it copied).

What it does:
  1. selects the files (include and exclude patterns of the manifest) and refuses symlinks, files over 50 MB and any path inside .git;
  2. scans every selected file for secrets (GitHub token prefixes, private key blocks, AWS access key ids, Slack token prefixes) and REFUSES
     the whole release on any hit (exit 4); the report names the file and the rule and NEVER prints the matched text;
  2b. DECISIONS F46: for every selected parameters/<set>/parameter_files_record.json the record must be readable, and the SHA-256 of every file that it lists under installed_files_sha256 and that
     exists in this master tree (copied or not: the big proving keys are left out of the copy but are still compared) must equal the recorded one; otherwise the whole release is REFUSED
     (exit 5) with nothing written; the report names the file and prints no content. A recorded file that is absent here (a proving file that `make parameters` has not fetched on this machine)
     cannot be compared and is not copied; that is not a refusal;
  3. plans the copy before writing anything: ADD (absent), SAME (identical), UPDATE (differs but the file is in the ledger and unchanged
     since the last release), REMOVE (in the ledger, no longer selected, unchanged since the last release), SKIP-HUMAN (human-owned path);
     any file that exists in the destination but is not in the ledger and differs, or is in the ledger but was edited since, is a CONFLICT
     and refuses the whole release (exit 3) with nothing written;
  4. unless --dry-run, copies each file atomically (temporary name then rename), removes the stale owned files and writes the ledger.

Exit codes: 0 success (or a clean dry run), 2 configuration or usage error, 3 conflicts, 4 secret found, 5 a parameter file that differs from its record (or an unreadable record).

Usage: python tools/release_to_github_directory.py [--dry-run] [--source-root DIR] [--destination DIR] [--manifest FILE] [--ledger FILE]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Pattern, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DESTINATION = PROJECT_ROOT.parent.parent / "github" / "airs-zero-knowledge-privacy-recipes"
DEFAULT_MANIFEST_PATH = PROJECT_ROOT / "release" / "release_manifest.json"
DEFAULT_LEDGER_PATH = PROJECT_ROOT / "release" / "ledger_of_files_copied_to_the_release_directory.json"
MAXIMUM_FILE_SIZE_BYTES = 50 * 1024 * 1024

EXIT_CODE_SUCCESS = 0
EXIT_CODE_CONFIGURATION_OR_USAGE_ERROR = 2
EXIT_CODE_CONFLICTS_WITH_THE_DESTINATION = 3
EXIT_CODE_SECRET_FOUND_IN_A_SELECTED_FILE = 4
EXIT_CODE_PARAMETER_FILE_DIFFERS_FROM_ITS_RECORD = 5

# The secret patterns are assembled from pieces so that this file and the gate that tests it do not contain a complete match themselves.
SECRET_RULES: List[Tuple[str, Pattern[bytes]]] = [
  ("github_token_prefix", re.compile(rb"(?:gh[pousr]" + rb"_[A-Za-z0-9]{8,}|github_" + rb"pat_[A-Za-z0-9_]{8,})")),
  ("private_key_block", re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE " + rb"KEY-----")),
  ("aws_access_key_id", re.compile(rb"AK" + rb"IA[0-9A-Z]{16}")),
  ("slack_token_prefix", re.compile(rb"xox[baprs]" + rb"-[0-9A-Za-z-]{10,}")),
]


def convert_glob_pattern_to_regular_expression(glob_pattern: str) -> Pattern[str]:
  expression_parts: List[str] = []
  position = 0
  while position < len(glob_pattern):
    if glob_pattern.startswith("**/", position):
      expression_parts.append("(?:.*/)?")
      position += 3
    elif glob_pattern.startswith("**", position):
      expression_parts.append(".*")
      position += 2
    elif glob_pattern[position] == "*":
      expression_parts.append("[^/]*")
      position += 1
    elif glob_pattern[position] == "?":
      expression_parts.append("[^/]")
      position += 1
    else:
      expression_parts.append(re.escape(glob_pattern[position]))
      position += 1
  return re.compile("^" + "".join(expression_parts) + "$")


def compute_sha256_hex_of_file(file_path: Path) -> str:
  digest = hashlib.sha256()
  with open(file_path, "rb") as opened_file:
    for block in iter(lambda: opened_file.read(1024 * 1024), b""):
      digest.update(block)
  return digest.hexdigest()


class ReleaseConfigurationError(Exception):
  pass


def select_source_files_named_by_manifest(source_root: Path, include_patterns: List[str], exclude_patterns: List[str]) -> List[str]:
  include_expressions = [convert_glob_pattern_to_regular_expression(pattern) for pattern in include_patterns]
  exclude_expressions = [convert_glob_pattern_to_regular_expression(pattern) for pattern in exclude_patterns]
  selected_relative_paths: List[str] = []
  for directory_path, directory_names, file_names in os.walk(source_root, followlinks=False):
    relative_directory = os.path.relpath(directory_path, source_root).replace(os.sep, "/")
    # Prune heavy directories that no include pattern could want, so that walking node_modules and virtualenvs stays cheap.
    directory_names[:] = sorted(
      name for name in directory_names
      if name not in ("node_modules", "__pycache__", ".git") and not name.startswith(".venv") and name != "build")
    for file_name in sorted(file_names):
      relative_path = file_name if relative_directory == "." else f"{relative_directory}/{file_name}"
      if not any(expression.match(relative_path) for expression in include_expressions):
        continue
      if any(expression.match(relative_path) for expression in exclude_expressions):
        continue
      selected_relative_paths.append(relative_path)
    for directory_name in directory_names:
      directory_relative = directory_name if relative_directory == "." else f"{relative_directory}/{directory_name}"
      if (source_root / directory_relative).is_symlink():
        raise ReleaseConfigurationError(f"refusing: {directory_relative} is a symbolic link to a directory")
  return sorted(set(selected_relative_paths))


def refuse_unsafe_selected_files(source_root: Path, relative_paths: List[str]) -> None:
  for relative_path in relative_paths:
    if relative_path == ".git" or relative_path.startswith(".git/") or "/.git/" in relative_path:
      raise ReleaseConfigurationError(f"refusing: the manifest selects a path inside a .git directory: {relative_path}")
    file_path = source_root / relative_path
    if file_path.is_symlink():
      raise ReleaseConfigurationError(f"refusing: {relative_path} is a symbolic link")
    if not file_path.is_file():
      raise ReleaseConfigurationError(f"refusing: {relative_path} is not a regular file")
    if file_path.stat().st_size > MAXIMUM_FILE_SIZE_BYTES:
      raise ReleaseConfigurationError(f"refusing: {relative_path} is larger than {MAXIMUM_FILE_SIZE_BYTES} bytes")


def find_secrets_in_selected_files(source_root: Path, relative_paths: List[str]) -> List[Tuple[str, str]]:
  findings: List[Tuple[str, str]] = []
  for relative_path in relative_paths:
    file_bytes = (source_root / relative_path).read_bytes()
    for rule_name, expression in SECRET_RULES:
      if expression.search(file_bytes):
        findings.append((relative_path, rule_name))
  return findings


def list_the_parameter_files_that_differ_from_their_records(source_root: Path, selected_relative_paths: List[str]) -> List[str]:
  """DECISIONS F46: one description for every problem between a selected parameter record and the files it lists. The descriptions name files and never contain file content.

  A record is `parameters/<set>/parameter_files_record.json`; the files it lists under `installed_files_sha256` live in the same directory. A listed file that is absent from this tree is skipped
  (a proving file that `make parameters` has not fetched on this machine is neither copied nor comparable); a listed file that exists is compared whether or not the manifest copies it, because
  a release whose verification key belongs to another proving key than the one on this machine is the inconsistency that F46 is about."""
  problems: List[str] = []
  for relative_path in selected_relative_paths:
    if not (relative_path.startswith("parameters/") and relative_path.endswith("/parameter_files_record.json")):
      continue
    directory_relative_path = relative_path.rsplit("/", 1)[0]
    try:
      recorded_hashes = dict(json.loads((source_root / relative_path).read_text(encoding="utf-8"))["installed_files_sha256"])
    except (ValueError, KeyError, TypeError, OSError) as reading_problem:
      problems.append(f"{relative_path}: the record cannot be read as a parameter record ({type(reading_problem).__name__})")
      continue
    for file_name, recorded_hash in sorted(recorded_hashes.items()):
      file_relative_path = f"{directory_relative_path}/{file_name}"
      file_path = source_root / file_relative_path
      if not file_path.is_file():
        continue
      actual_hash = compute_sha256_hex_of_file(file_path)
      if actual_hash != recorded_hash:
        problems.append(f"{file_relative_path}: its SHA-256 is {actual_hash[:16]}... but {relative_path} records {str(recorded_hash)[:16]}...")
  return problems


def load_ledger(ledger_path: Path, destination: Path) -> Dict[str, str]:
  if not ledger_path.exists():
    return {}
  ledger = json.loads(ledger_path.read_text())
  if ledger.get("destination") != str(destination):
    return {}
  return dict(ledger.get("files", {}))


def write_ledger(ledger_path: Path, destination: Path, owned_file_hashes: Dict[str, str]) -> None:
  ledger_path.parent.mkdir(parents=True, exist_ok=True)
  temporary_path = ledger_path.with_suffix(".json.part")
  temporary_path.write_text(json.dumps({"destination": str(destination), "files": dict(sorted(owned_file_hashes.items()))}, indent=1) + "\n")
  os.replace(temporary_path, ledger_path)


def plan_the_release(
    source_root: Path, destination: Path, selected_relative_paths: List[str], human_owned_paths: List[str],
    ledger: Dict[str, str]) -> Tuple[List[Tuple[str, str]], List[str]]:
  """Returns (actions, conflicts); an action is (kind, relative_path) with kind in ADD SAME UPDATE REMOVE SKIP-HUMAN KEEP-EDITED FORGET."""
  actions: List[Tuple[str, str]] = []
  conflicts: List[str] = []
  for relative_path in selected_relative_paths:
    if relative_path in human_owned_paths:
      actions.append(("SKIP-HUMAN", relative_path))
      continue
    destination_path = destination / relative_path
    for parent in destination_path.parents:
      if parent == destination:
        break
      if parent.exists() and not parent.is_dir():
        conflicts.append(f"{relative_path}: a parent path component exists and is not a directory")
        break
    if destination_path.is_symlink():
      conflicts.append(f"{relative_path}: the destination path is a symbolic link")
      continue
    if not destination_path.exists():
      actions.append(("ADD", relative_path))
      continue
    if destination_path.is_dir():
      conflicts.append(f"{relative_path}: the destination path is a directory")
      continue
    destination_hash = compute_sha256_hex_of_file(destination_path)
    if destination_hash == compute_sha256_hex_of_file(source_root / relative_path):
      actions.append(("SAME", relative_path))
    elif relative_path in ledger and ledger[relative_path] == destination_hash:
      actions.append(("UPDATE", relative_path))
    elif relative_path in ledger:
      conflicts.append(f"{relative_path}: edited in the destination since the last release")
    else:
      conflicts.append(f"{relative_path}: exists in the destination, differs, and was not put there by this tool")
  selected_set = set(selected_relative_paths)
  for relative_path, recorded_hash in sorted(ledger.items()):
    if relative_path in selected_set:
      continue
    destination_path = destination / relative_path
    if relative_path in human_owned_paths:
      actions.append(("FORGET", relative_path))
    elif not destination_path.exists():
      actions.append(("FORGET", relative_path))
    elif destination_path.is_file() and not destination_path.is_symlink() and compute_sha256_hex_of_file(destination_path) == recorded_hash:
      actions.append(("REMOVE", relative_path))
    else:
      actions.append(("KEEP-EDITED", relative_path))
  return actions, conflicts


def copy_file_atomically_preserving_the_executable_bit(source_path: Path, destination_path: Path) -> None:
  destination_path.parent.mkdir(parents=True, exist_ok=True)
  temporary_path = destination_path.with_name(destination_path.name + ".release_part")
  temporary_path.write_bytes(source_path.read_bytes())
  os.chmod(temporary_path, 0o755 if os.access(source_path, os.X_OK) else 0o644)
  os.replace(temporary_path, destination_path)


def remove_empty_parent_directories_below(destination: Path, removed_file_path: Path) -> None:
  parent = removed_file_path.parent
  while parent != destination and destination in parent.parents:
    try:
      parent.rmdir()
    except OSError:
      break
    parent = parent.parent


def run_the_release(
    source_root: Path, destination: Path, manifest_path: Path, ledger_path: Path, is_dry_run: bool) -> int:
  try:
    manifest = json.loads(manifest_path.read_text())
    include_patterns = list(manifest["include"])
    exclude_patterns = list(manifest.get("exclude", []))
    human_owned_paths = list(manifest.get("destination_paths_owned_by_the_human_and_never_written_or_deleted", []))
    if not destination.is_dir():
      raise ReleaseConfigurationError(f"the destination directory does not exist (this tool never creates it): {destination}")
    if destination == source_root or source_root in destination.parents or destination in source_root.parents:
      raise ReleaseConfigurationError("the destination and the source tree must be separate directories (neither may contain the other)")
    if not (destination / ".git").exists():
      print(f"WARNING: {destination} has no .git entry; continuing because nothing here depends on it")
    selected_relative_paths = select_source_files_named_by_manifest(source_root, include_patterns, exclude_patterns)
    if not selected_relative_paths:
      raise ReleaseConfigurationError("the manifest selects no files; an empty release is refused")
    refuse_unsafe_selected_files(source_root, selected_relative_paths)
  except (ReleaseConfigurationError, KeyError, ValueError, OSError) as configuration_problem:
    print(f"CONFIGURATION ERROR: {configuration_problem}")
    return EXIT_CODE_CONFIGURATION_OR_USAGE_ERROR

  secret_findings = find_secrets_in_selected_files(source_root, selected_relative_paths)
  if secret_findings:
    for relative_path, rule_name in secret_findings:
      print(f"SECRET REFUSED: {relative_path} matches rule {rule_name} (the matched text is deliberately not printed)")
    print(f"RELEASE REFUSED: {len(secret_findings)} secret finding(s); nothing was copied")
    return EXIT_CODE_SECRET_FOUND_IN_A_SELECTED_FILE

  parameter_file_problems = list_the_parameter_files_that_differ_from_their_records(source_root, selected_relative_paths)
  if parameter_file_problems:
    for problem_description in parameter_file_problems:
      print(f"PARAMETER FILE REFUSED: {problem_description}")
    print(f"RELEASE REFUSED: {len(parameter_file_problems)} parameter file problem(s) (DECISIONS F46); nothing was copied")
    return EXIT_CODE_PARAMETER_FILE_DIFFERS_FROM_ITS_RECORD

  ledger = load_ledger(ledger_path, destination)
  actions, conflicts = plan_the_release(source_root, destination, selected_relative_paths, human_owned_paths, ledger)
  if conflicts:
    for conflict in conflicts:
      print(f"CONFLICT: {conflict}")
    print(f"RELEASE REFUSED: {len(conflicts)} conflict(s); nothing was written")
    return EXIT_CODE_CONFLICTS_WITH_THE_DESTINATION

  counts: Dict[str, int] = {}
  for kind, relative_path in actions:
    counts[kind] = counts.get(kind, 0) + 1
    if kind != "SAME":
      print(f"{kind:<11} {relative_path}")
  summary = ", ".join(f"{kind}={counts[kind]}" for kind in sorted(counts))
  print(f"PLAN: {len(selected_relative_paths)} files selected; {summary}")

  if is_dry_run:
    print("DRY RUN: nothing was written")
    return EXIT_CODE_SUCCESS

  owned_file_hashes = dict(ledger)
  for kind, relative_path in actions:
    destination_path = destination / relative_path
    if kind in ("ADD", "UPDATE"):
      copy_file_atomically_preserving_the_executable_bit(source_root / relative_path, destination_path)
      owned_file_hashes[relative_path] = compute_sha256_hex_of_file(destination_path)
    elif kind == "SAME":
      owned_file_hashes[relative_path] = compute_sha256_hex_of_file(destination_path)
    elif kind == "REMOVE":
      destination_path.unlink()
      remove_empty_parent_directories_below(destination, destination_path)
      owned_file_hashes.pop(relative_path, None)
    elif kind in ("FORGET", "KEEP-EDITED"):
      owned_file_hashes.pop(relative_path, None)
  write_ledger(ledger_path, destination, owned_file_hashes)
  print(f"RELEASE COPIED to {destination}")
  print("NOTHING WAS COMMITTED OR PUSHED. Review with `git status` in the destination; publishing is the human's act.")
  return EXIT_CODE_SUCCESS


def main(argument_list: Optional[List[str]] = None) -> int:
  parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
  parser.add_argument("--dry-run", action="store_true")
  parser.add_argument("--source-root", default=str(PROJECT_ROOT))
  parser.add_argument("--destination", default=str(DEFAULT_DESTINATION))
  parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST_PATH))
  parser.add_argument("--ledger", default=str(DEFAULT_LEDGER_PATH))
  arguments = parser.parse_args(argument_list)
  return run_the_release(
    Path(arguments.source_root).resolve(), Path(arguments.destination).resolve(), Path(arguments.manifest).resolve(),
    Path(arguments.ledger).resolve(), arguments.dry_run)


if __name__ == "__main__":
  sys.exit(main())
