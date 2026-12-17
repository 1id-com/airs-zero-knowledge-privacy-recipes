"""Copies the third-party circuit sources that the two Level B circuits include out of the upstream checkouts under build/third_party/ into circuits/third_party/, and checks them.

Why vendored copies: a user who clones this repository must be able to compile the Level B circuits without cloning anything else, and the circuits must not change underneath us
when an upstream repository moves. So the files are copied (only the files that the include closure of the two entry files reaches), each with its SHA-256, the upstream repository,
the exact upstream commit and the licence text, all recorded in circuits/third_party/MANIFEST.json. Nothing is edited except ONE kind of line, described next.

The one change: the upstream P-256 sources include circomlib as `../node_modules/circomlib/circuits/<file>` (each upstream checkout carries its own circomlib). This project's own
templates include it as `circomlib/circuits/<file>` through the library path `-l node_modules`; compiled together, the compiler would see two copies of the same templates at two paths and
stop with "BinSum is already in use" (seen 2026-12-15 on the first compile of the Level B prototype). So in the P-256 sources, in `include` lines only, the prefix
`../node_modules/circomlib/circuits/` is replaced by `circomlib/circuits/`. The zk-email sources already use `circomlib/circuits/<file>` and are copied byte for byte.

Usage (from the project root; the pinned upstream commits must be checked out under build/third_party/, see UPSTREAM_SOURCES below):
  .venv312/bin/python tools/vendor_the_third_party_circuits_for_level_b.py --write   copy the files and write the manifest (replaces circuits/third_party completely)
  .venv312/bin/python tools/vendor_the_third_party_circuits_for_level_b.py --check   compare circuits/third_party with its manifest and (when the upstream checkouts are present)
                                                                                     with what --write would produce; exits non-zero on any difference
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set

PROJECT_ROOT = Path(__file__).resolve().parent.parent
UPSTREAM_CHECKOUTS_DIRECTORY = PROJECT_ROOT / "build" / "third_party"
VENDORED_DIRECTORY = PROJECT_ROOT / "circuits" / "third_party"
MANIFEST_PATH = VENDORED_DIRECTORY / "MANIFEST.json"
MANIFEST_FORMAT_NAME = "airs-zkpr-vendored-third-party-circuits-v1"

UPSTREAM_CIRCOMLIB_INCLUDE_PREFIX = "../node_modules/circomlib/circuits/"
THIS_PROJECTS_CIRCOMLIB_INCLUDE_PREFIX = "circomlib/circuits/"
INCLUDE_LINE_PATTERN = re.compile(r'^\s*include\s+"([^"]+)"\s*;')

# Each entry describes one upstream repository: where its checkout must be, which commit, which file starts the include closure, where its licence text is, and whether its circomlib
# include prefix is rewritten. `commit_of_the_nested_repository` entries are git submodules whose files are part of the include closure (their commit is recorded too).
UPSTREAM_SOURCES: List[Dict[str, object]] = [
  {
    "vendored_directory_name": "circom-ecdsa-p256",
    "what_it_provides": "ECDSAVerifyNoPubkeyCheck(43, 6): verification of an ECDSA signature over P-256 (does NOT check that the public key is on the curve; the publisher must)",
    "upstream_repository_url": "https://github.com/privacy-ethereum/circom-ecdsa-p256",
    "upstream_commit": "5b916ea5241d07c5b5953dd5724d7fb771ad76d8",
    "checkout_directory_name": "circom-ecdsa-p256",
    "entry_file_relative_to_the_checkout": "circuits/ecdsa.circom",
    "licence_file_relative_to_the_checkout": "LICENSE",
    "licence_name_as_stated_by_the_repository": "GNU General Public License version 3 (the repository's LICENSE file; the vendored files carry no per-file licence notice)",
    "rewrite_the_upstream_circomlib_include_prefix": True,
    "nested_repositories": [
      {
        "path_relative_to_the_checkout": "circuits/circom-pairing",
        "upstream_repository_url": "https://github.com/SleepingShell/circom-pairing.git",
        "upstream_commit": "32d375466837e98c3aa6102d9f53380f66b439bd",
        "licence_file_relative_to_that_repository": "LICENSE.md",
        "licence_name_as_stated_by_the_repository": "GNU General Public License version 3 (the repository's LICENSE.md; byte-identical to the licence text of its parent repository)"}]},
  {
    "vendored_directory_name": "zk-email-verify",
    "what_it_provides": "RSAVerifier65537(121, 17): verification of an RSASSA-PKCS1-v1_5 signature with public exponent 65537 over a 2048-bit modulus",
    "upstream_repository_url": "https://github.com/zkemail/zk-email-verify",
    "upstream_commit": "066c8742a5e60519597697e579333b703ffa6ad2",
    "checkout_directory_name": "zk-email-verify",
    "entry_file_relative_to_the_checkout": "packages/circuits/lib/rsa.circom",
    "licence_file_relative_to_the_checkout": "LICENSE",
    "licence_name_as_stated_by_the_repository": "MIT (the repository's LICENSE file and the `license` field of packages/circuits/package.json)",
    "rewrite_the_upstream_circomlib_include_prefix": False,
    "nested_repositories": []}]


def sha256_hexadecimal_of_bytes(data: bytes) -> str:
  return hashlib.sha256(data).hexdigest()


def read_the_commit_that_a_checkout_has_checked_out(checkout_directory: Path) -> str:
  completed = subprocess.run(["git", "-C", str(checkout_directory), "rev-parse", "HEAD"], capture_output=True, text=True, check=False)
  if completed.returncode != 0:
    raise AssertionError(f"git rev-parse HEAD failed in {checkout_directory}: {completed.stderr.strip()}")
  return completed.stdout.strip()


def find_the_files_that_the_include_closure_of_an_entry_file_reaches(entry_file_path: Path) -> Dict[str, List[str]]:
  """Returns {"files": sorted paths (as text) of every file reached, "external_includes": sorted include texts that name circomlib}. Every other include must resolve to a file."""
  reached_paths: Set[Path] = set()
  external_include_texts: Set[str] = set()
  paths_still_to_read = [entry_file_path.resolve()]
  while paths_still_to_read:
    current_path = paths_still_to_read.pop()
    if current_path in reached_paths:
      continue
    reached_paths.add(current_path)
    for line in current_path.read_text(encoding="utf-8").splitlines():
      match = INCLUDE_LINE_PATTERN.match(line)
      if not match:
        continue
      included_text = match.group(1)
      if included_text.startswith(UPSTREAM_CIRCOMLIB_INCLUDE_PREFIX):
        external_include_texts.add(THIS_PROJECTS_CIRCOMLIB_INCLUDE_PREFIX + included_text[len(UPSTREAM_CIRCOMLIB_INCLUDE_PREFIX):])
        continue
      if included_text.startswith(THIS_PROJECTS_CIRCOMLIB_INCLUDE_PREFIX):
        external_include_texts.add(included_text)
        continue
      resolved_path = (current_path.parent / included_text).resolve()
      if not resolved_path.is_file():
        raise AssertionError(f"{current_path} includes {included_text!r}, which does not resolve to a file (looked for {resolved_path})")
      paths_still_to_read.append(resolved_path)
  return {"files": sorted(str(path) for path in reached_paths), "external_includes": sorted(external_include_texts)}


def apply_the_one_permitted_change_to_the_text_of_a_file(upstream_text: str, rewrite_the_upstream_circomlib_include_prefix: bool) -> str:
  """Replaces the circomlib prefix in include lines only (nothing else may change, so that a diff against upstream shows exactly these lines)."""
  if not rewrite_the_upstream_circomlib_include_prefix:
    return upstream_text
  rewritten_lines = []
  for line in upstream_text.splitlines(keepends=True):
    if INCLUDE_LINE_PATTERN.match(line) and UPSTREAM_CIRCOMLIB_INCLUDE_PREFIX in line:
      line = line.replace(UPSTREAM_CIRCOMLIB_INCLUDE_PREFIX, THIS_PROJECTS_CIRCOMLIB_INCLUDE_PREFIX)
    rewritten_lines.append(line)
  return "".join(rewritten_lines)


def compute_what_the_vendored_directory_must_contain_from_the_upstream_checkouts() -> Dict[str, object]:
  """Returns {"file_bytes_by_path_relative_to_the_vendored_directory": {...}, "manifest": {...}} computed from build/third_party; raises when a checkout is missing or not at its pinned commit."""
  file_bytes_by_relative_path: Dict[str, bytes] = {}
  manifest_sources: List[Dict[str, object]] = []
  for description in UPSTREAM_SOURCES:
    checkout_directory = UPSTREAM_CHECKOUTS_DIRECTORY / str(description["checkout_directory_name"])
    if not checkout_directory.is_dir():
      raise AssertionError(f"the upstream checkout {checkout_directory} is missing: clone {description['upstream_repository_url']} there and check out {description['upstream_commit']}")
    checked_out_commit = read_the_commit_that_a_checkout_has_checked_out(checkout_directory)
    if checked_out_commit != description["upstream_commit"]:
      raise AssertionError(f"{checkout_directory} is at {checked_out_commit}, the pinned commit is {description['upstream_commit']}")
    nested_records = []
    for nested in description["nested_repositories"]:  # type: ignore[union-attr]
      nested_directory = checkout_directory / str(nested["path_relative_to_the_checkout"])
      nested_commit = read_the_commit_that_a_checkout_has_checked_out(nested_directory)
      if nested_commit != nested["upstream_commit"]:
        raise AssertionError(f"{nested_directory} is at {nested_commit}, the pinned commit is {nested['upstream_commit']}")
      nested_licence_bytes = (nested_directory / str(nested["licence_file_relative_to_that_repository"])).read_bytes()
      nested_records.append({**nested, "sha256_of_its_licence_file": sha256_hexadecimal_of_bytes(nested_licence_bytes)})
    closure = find_the_files_that_the_include_closure_of_an_entry_file_reaches(checkout_directory / str(description["entry_file_relative_to_the_checkout"]))
    file_records: Dict[str, Dict[str, object]] = {}
    for upstream_path_text in closure["files"]:
      upstream_path = Path(upstream_path_text)
      path_relative_to_the_checkout = upstream_path.relative_to(checkout_directory.resolve()).as_posix()
      upstream_text = upstream_path.read_text(encoding="utf-8")
      vendored_text = apply_the_one_permitted_change_to_the_text_of_a_file(upstream_text, bool(description["rewrite_the_upstream_circomlib_include_prefix"]))
      path_relative_to_the_vendored_directory = f"{description['vendored_directory_name']}/{path_relative_to_the_checkout}"
      file_bytes_by_relative_path[path_relative_to_the_vendored_directory] = vendored_text.encode("utf-8")
      file_records[path_relative_to_the_checkout] = {
        "sha256_of_the_upstream_file": sha256_hexadecimal_of_bytes(upstream_text.encode("utf-8")),
        "sha256_of_the_vendored_file": sha256_hexadecimal_of_bytes(vendored_text.encode("utf-8")),
        "changed_by_this_project": vendored_text != upstream_text,
        "the_change": ("circomlib include prefix rewritten in include lines only" if vendored_text != upstream_text else "none, copied byte for byte")}
    licence_bytes = (checkout_directory / str(description["licence_file_relative_to_the_checkout"])).read_bytes()
    licence_path_relative_to_the_vendored_directory = f"{description['vendored_directory_name']}/LICENSE"
    file_bytes_by_relative_path[licence_path_relative_to_the_vendored_directory] = licence_bytes
    manifest_sources.append({
      "vendored_directory_name": description["vendored_directory_name"], "what_it_provides": description["what_it_provides"],
      "upstream_repository_url": description["upstream_repository_url"], "upstream_commit": description["upstream_commit"],
      "entry_file_relative_to_the_checkout": description["entry_file_relative_to_the_checkout"],
      "licence_name_as_stated_by_the_repository": description["licence_name_as_stated_by_the_repository"],
      "licence_file_in_this_repository": f"circuits/third_party/{licence_path_relative_to_the_vendored_directory}",
      "sha256_of_the_licence_file": sha256_hexadecimal_of_bytes(licence_bytes),
      "nested_repositories": nested_records,
      "circomlib_includes_resolved_through_the_library_path": closure["external_includes"],
      "files_relative_to_the_upstream_checkout": file_records})
  manifest = {
    "manifest_format": MANIFEST_FORMAT_NAME,
    "what_this_file_is": ("Record of the third-party circuit sources copied into circuits/third_party by tools/vendor_the_third_party_circuits_for_level_b.py. "
                          "Only files reached by the include closure of the entry files are copied; the one change allowed is described in that tool's header."),
    "sources": manifest_sources}
  return {"file_bytes_by_path_relative_to_the_vendored_directory": file_bytes_by_relative_path, "manifest": manifest}


def render_the_manifest_text(manifest: Dict[str, object]) -> str:
  return json.dumps(manifest, indent=2, sort_keys=True) + "\n"


def write_the_vendored_directory() -> int:
  computed = compute_what_the_vendored_directory_must_contain_from_the_upstream_checkouts()
  if VENDORED_DIRECTORY.exists():
    shutil.rmtree(VENDORED_DIRECTORY)
  file_bytes_by_relative_path: Dict[str, bytes] = computed["file_bytes_by_path_relative_to_the_vendored_directory"]  # type: ignore[assignment]
  for relative_path, file_bytes in sorted(file_bytes_by_relative_path.items()):
    destination_path = VENDORED_DIRECTORY / relative_path
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    destination_path.write_bytes(file_bytes)
  MANIFEST_PATH.write_text(render_the_manifest_text(computed["manifest"]), encoding="utf-8")  # type: ignore[arg-type]
  print(f"VENDORED {len(file_bytes_by_relative_path)} files into {VENDORED_DIRECTORY.relative_to(PROJECT_ROOT)} and wrote MANIFEST.json")
  return 0


def list_the_problems_with_the_vendored_directory(compare_with_the_upstream_checkouts_when_present: bool) -> List[str]:
  """Empty list = the directory equals its manifest (and, when the checkouts exist and the flag is set, equals what --write would produce)."""
  problems: List[str] = []
  if not MANIFEST_PATH.is_file():
    return [f"{MANIFEST_PATH.relative_to(PROJECT_ROOT)} is missing"]
  manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
  if manifest.get("manifest_format") != MANIFEST_FORMAT_NAME:
    problems.append(f"the manifest format is {manifest.get('manifest_format')!r}, expected {MANIFEST_FORMAT_NAME!r}")
  expected_relative_paths: Set[str] = set()
  for source in manifest["sources"]:
    directory_name = source["vendored_directory_name"]
    licence_relative_path = f"{directory_name}/LICENSE"
    expected_relative_paths.add(licence_relative_path)
    licence_path = VENDORED_DIRECTORY / licence_relative_path
    if not licence_path.is_file():
      problems.append(f"the licence file {licence_relative_path} is missing")
    elif sha256_hexadecimal_of_bytes(licence_path.read_bytes()) != source["sha256_of_the_licence_file"]:
      problems.append(f"the licence file {licence_relative_path} differs from the manifest")
    for path_relative_to_the_checkout, record in source["files_relative_to_the_upstream_checkout"].items():
      relative_path = f"{directory_name}/{path_relative_to_the_checkout}"
      expected_relative_paths.add(relative_path)
      path = VENDORED_DIRECTORY / relative_path
      if not path.is_file():
        problems.append(f"{relative_path} is missing")
      elif sha256_hexadecimal_of_bytes(path.read_bytes()) != record["sha256_of_the_vendored_file"]:
        problems.append(f"{relative_path} differs from the manifest")
  actual_relative_paths = {path.relative_to(VENDORED_DIRECTORY).as_posix() for path in VENDORED_DIRECTORY.rglob("*") if path.is_file() and path != MANIFEST_PATH}
  for unexpected in sorted(actual_relative_paths - expected_relative_paths):
    problems.append(f"{unexpected} is in circuits/third_party but not in the manifest")
  if compare_with_the_upstream_checkouts_when_present and all((UPSTREAM_CHECKOUTS_DIRECTORY / str(description["checkout_directory_name"])).is_dir() for description in UPSTREAM_SOURCES):
    computed = compute_what_the_vendored_directory_must_contain_from_the_upstream_checkouts()
    if render_the_manifest_text(computed["manifest"]) != MANIFEST_PATH.read_text(encoding="utf-8"):  # type: ignore[arg-type]
      problems.append("the manifest differs from the one that --write would produce from the upstream checkouts")
    for relative_path, expected_bytes in computed["file_bytes_by_path_relative_to_the_vendored_directory"].items():  # type: ignore[union-attr]
      path = VENDORED_DIRECTORY / relative_path
      if path.is_file() and path.read_bytes() != expected_bytes:
        problems.append(f"{relative_path} differs from what --write would produce from the upstream checkouts")
  return problems


def check_the_vendored_directory() -> int:
  problems = list_the_problems_with_the_vendored_directory(True)
  for problem in problems:
    print(f"PROBLEM: {problem}")
  manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8")) if MANIFEST_PATH.is_file() else {"sources": []}
  upstream_checkouts_present = all((UPSTREAM_CHECKOUTS_DIRECTORY / str(description["checkout_directory_name"])).is_dir() for description in UPSTREAM_SOURCES)
  print(f"CHECKED {sum(len(source['files_relative_to_the_upstream_checkout']) for source in manifest['sources'])} vendored circuit files "
        f"({'also compared with the upstream checkouts' if upstream_checkouts_present else 'upstream checkouts not present: compared with the manifest only'}); problems: {len(problems)}")
  return 1 if problems else 0


def main(arguments: Optional[List[str]] = None) -> int:
  arguments = sys.argv[1:] if arguments is None else arguments
  if arguments == ["--write"]:
    return write_the_vendored_directory()
  if arguments == ["--check"]:
    return check_the_vendored_directory()
  print(__doc__)
  return 2


if __name__ == "__main__":
  sys.exit(main())
