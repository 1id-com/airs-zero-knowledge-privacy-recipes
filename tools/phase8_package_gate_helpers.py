"""Helpers of gate C8.3 (the two packages): they READ the three built archives (a wheel, a source distribution, an npm tarball) into plain data, say what each archive SHOULD hold from the clean
export that it was built from (an oracle that does not use the build tools: the rules of setup.py, MANIFEST.in and package.json are typed below), and REWRITE a copy of an archive with one
planted defect (a member dropped, replaced or added, a symbolic link added) for the negative controls of the gate.

Nothing here builds or installs anything: the gate runs tools/build_the_two_packages_from_a_clean_export_and_install_each_alone.py for that, then calls these functions on what it made.
Nothing here reads a secret: the archives are scanned with the rules that the caller passes in (the gate passes the rules of the release tool).
"""
from __future__ import annotations

import base64
import dataclasses
import email.message
import email.parser
import fnmatch
import hashlib
import io
import re
import stat
import tarfile
import zipfile
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

NAME_OF_THE_PACKAGE_WITH_HYPHENS = "airs-zero-knowledge-privacy-recipes"
NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY = "airs_zero_knowledge_privacy_recipes"

KIND_OF_A_MEMBER_THAT_IS_A_FILE = "file"
KIND_OF_A_MEMBER_THAT_IS_A_DIRECTORY = "directory"
KIND_OF_A_MEMBER_THAT_IS_A_SYMBOLIC_LINK = "symbolic link"
KIND_OF_A_MEMBER_THAT_IS_A_HARD_LINK = "hard link"
KIND_OF_A_MEMBER_THAT_IS_SOMETHING_ELSE = "something else (a device, a pipe)"

# What the build tools may never put into an archive, whatever the pattern files say: a proving key, a witness calculator, a powers-of-tau file, compiled Python.
SUFFIXES_OF_FILES_THAT_NO_ARCHIVE_MAY_HOLD = (".zkey", ".wasm", ".ptau", ".pyc", ".pyo", ".pyd")

# Every JSON file of the vectors directory holds keys or secrets (the vectors are made from them) and must say TEST DATA, except the snapshots of the draft and of the specification, which are text.
PREFIXES_OF_THE_VECTOR_FILES_THAT_HOLD_NO_KEY_BY_THEIR_KIND = ("draft_", "frozen_specification_snapshot_")
EXPRESSION_OF_THE_NAME_OF_A_VECTOR_FILE_INSIDE_AN_ARCHIVE = re.compile(r"(^|/)_?vectors/([^/]+\.json)$")
LABEL_THAT_A_FILE_OF_TEST_KEYS_MUST_CARRY = b"TEST DATA"

# The files that the wheel's setup.py copies into the package, typed from the header of setup.py and from DECISIONS F60 (NOT read from setup.py: the gate checks the BUILT wheel against these
# rules, so a change of setup.py that adds or drops a file is a change of this table as well). (source directory of the export, directory inside the package, patterns of the files kept;
# a `*` stays inside one path segment, which is stricter than the fnmatch that setup.py uses: a deeper file that setup.py would also take is reported as unexpected)
TREES_THAT_THE_WHEEL_COPIES_INTO_THE_PACKAGE = (
  ("recipes", "_recipes", ("*/python/*.py", "*/README.md", "*/LINKED_LIBRARIES.json")),
  ("parameters", "_parameters", ("*/verification_key.json", "*/parameter_files_record.json", "*/PROVENANCE.md")),
  ("spec", "specification_files", ("*.json",)),
  ("vectors", "_vectors", ("*.json", "README.md")),
)

# The files that the source distribution holds besides the ones that the build writes, typed from MANIFEST.in: (directory of the export, patterns of the files kept; None keeps all)
FILES_AT_THE_ROOT_THAT_THE_SOURCE_DISTRIBUTION_HOLDS = ("LICENSE", "MANIFEST.in", "README.md", "pyproject.toml", "requirements-dev.txt", "setup.py")
DIRECTORIES_THAT_THE_SOURCE_DISTRIBUTION_HOLDS_WHOLE = ("python", "recipes", "spec", "vectors")
PATTERNS_OF_THE_FILES_OF_THE_PARAMETER_DIRECTORIES_THAT_THE_SOURCE_DISTRIBUTION_HOLDS = ("*.json", "*.md")
FILES_THAT_THE_BUILD_WRITES_INTO_THE_SOURCE_DISTRIBUTION = (
  "PKG-INFO", "setup.cfg",
  f"python/{NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}.egg-info/PKG-INFO", f"python/{NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}.egg-info/SOURCES.txt",
  f"python/{NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}.egg-info/dependency_links.txt", f"python/{NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}.egg-info/requires.txt",
  f"python/{NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}.egg-info/top_level.txt")


@dataclasses.dataclass(frozen=True)
class ArchiveMember:
  stored_name: str
  name_without_the_top_directory: str
  kind: str
  size_in_bytes: int
  sha256_hexadecimal: str
  modification_time: Tuple[int, ...]
  mode: int


@dataclasses.dataclass(frozen=True)
class ArchiveView:
  label: str
  file_name: str
  size_in_bytes: int
  sha256_hexadecimal: str
  members: Tuple[ArchiveMember, ...]
  texts_of_the_members_that_the_checks_read: Dict[str, str]
  findings_of_the_scan_of_every_member: Tuple[Tuple[str, str], ...]
  vector_files_that_do_not_say_test_data: Tuple[str, ...]

  def files_by_name(self) -> Dict[str, ArchiveMember]:
    return {member.name_without_the_top_directory: member for member in self.members if member.kind == KIND_OF_A_MEMBER_THAT_IS_A_FILE}

  def names_of_all_members(self) -> List[str]:
    return [member.name_without_the_top_directory for member in self.members]


@dataclasses.dataclass(frozen=True)
class BuiltPackages:
  wheel: ArchiveView
  source_distribution: ArchiveView
  npm_tarball: ArchiveView
  export_root: Path
  text_of_the_requirements_file_of_the_export: str
  text_of_the_npm_lock_file_of_the_export: Optional[str]
  text_of_the_readme_of_the_export: str
  text_of_the_python_build_log: str
  text_of_the_npm_pack_log: str
  licence_statement_of_the_draft: Optional[str]


def compute_sha256_hexadecimal_of_bytes(data: bytes) -> str:
  return hashlib.sha256(data).hexdigest()


def compute_sha256_hexadecimal_of_file(path: Path) -> str:
  return compute_sha256_hexadecimal_of_bytes(path.read_bytes())


def is_a_vector_file_of_keys_that_does_not_say_test_data(relative_name: str, data: bytes) -> Optional[str]:
  """The short name of the vector file when the member is a vector file that holds keys (not a snapshot of the draft or of the specification) and lacks the label TEST DATA, else None."""
  match = EXPRESSION_OF_THE_NAME_OF_A_VECTOR_FILE_INSIDE_AN_ARCHIVE.search(relative_name)
  if match is None or match.group(2).startswith(PREFIXES_OF_THE_VECTOR_FILES_THAT_HOLD_NO_KEY_BY_THEIR_KIND):
    return None
  return None if LABEL_THAT_A_FILE_OF_TEST_KEYS_MUST_CARRY in data else match.group(2)


def is_a_member_whose_text_the_checks_read(relative_name: str) -> bool:
  return (relative_name.endswith((".dist-info/METADATA", ".dist-info/WHEEL", ".dist-info/RECORD", ".dist-info/top_level.txt", ".egg-info/SOURCES.txt", ".egg-info/requires.txt"))
          or relative_name in ("PKG-INFO", "setup.cfg", "package.json", "pyproject.toml", "MANIFEST.in", "README.md")
          or relative_name in (f"{NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}/__init__.py", f"python/{NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}/__init__.py"))


def read_the_wheel(path: Path, find_the_problems_in_the_bytes_of_a_member: Callable[[bytes], List[str]]) -> ArchiveView:
  members: List[ArchiveMember] = []
  texts: Dict[str, str] = {}
  findings: List[Tuple[str, str]] = []
  vector_files_without_the_label: List[str] = []
  with zipfile.ZipFile(path) as archive:
    for information in archive.infolist():
      name = information.filename
      mode = (information.external_attr >> 16) & 0xFFFF
      if name.endswith("/"):
        kind = KIND_OF_A_MEMBER_THAT_IS_A_DIRECTORY
        data = b""
      else:
        data = archive.read(information)
        if stat.S_ISLNK(mode):
          kind = KIND_OF_A_MEMBER_THAT_IS_A_SYMBOLIC_LINK
        elif mode == 0 or stat.S_ISREG(mode):
          kind = KIND_OF_A_MEMBER_THAT_IS_A_FILE
        else:
          kind = KIND_OF_A_MEMBER_THAT_IS_SOMETHING_ELSE
      members.append(ArchiveMember(name, name, kind, len(data), compute_sha256_hexadecimal_of_bytes(data), tuple(information.date_time), mode))
      if kind == KIND_OF_A_MEMBER_THAT_IS_A_FILE and is_a_member_whose_text_the_checks_read(name):
        texts[name] = data.decode("utf-8")
      for rule_name in find_the_problems_in_the_bytes_of_a_member(data):
        findings.append((name, rule_name))
      if kind == KIND_OF_A_MEMBER_THAT_IS_A_FILE:
        without_the_label = is_a_vector_file_of_keys_that_does_not_say_test_data(name, data)
        if without_the_label is not None:
          vector_files_without_the_label.append(without_the_label)
  return ArchiveView("wheel", path.name, path.stat().st_size, compute_sha256_hexadecimal_of_file(path), tuple(members), texts, tuple(findings), tuple(vector_files_without_the_label))


def read_a_gzip_tar_archive(path: Path, label: str, find_the_problems_in_the_bytes_of_a_member: Callable[[bytes], List[str]]) -> ArchiveView:
  """The first member names the top directory (`<name>-<version>` of a source distribution, `package` of an npm tarball); every other member must be below it, or its name is kept whole with
  a `../` in front, so that the comparison with the expected names reports it as unexpected."""
  members: List[ArchiveMember] = []
  texts: Dict[str, str] = {}
  findings: List[Tuple[str, str]] = []
  vector_files_without_the_label: List[str] = []
  with tarfile.open(path, mode="r:gz") as archive:
    stored_members = archive.getmembers()
    top_directory = stored_members[0].name.split("/")[0] if stored_members else ""
    for member in stored_members:
      stored_name = member.name
      if stored_name == top_directory:
        relative_name = ""
      elif stored_name.startswith(top_directory + "/"):
        relative_name = stored_name[len(top_directory) + 1:]
      else:
        relative_name = "../" + stored_name
      if member.isreg():
        kind = KIND_OF_A_MEMBER_THAT_IS_A_FILE
        data = archive.extractfile(member).read()
      elif member.isdir():
        kind = KIND_OF_A_MEMBER_THAT_IS_A_DIRECTORY
        data = b""
      elif member.issym():
        kind = KIND_OF_A_MEMBER_THAT_IS_A_SYMBOLIC_LINK
        data = member.linkname.encode("utf-8")
      elif member.islnk():
        kind = KIND_OF_A_MEMBER_THAT_IS_A_HARD_LINK
        data = member.linkname.encode("utf-8")
      else:
        kind = KIND_OF_A_MEMBER_THAT_IS_SOMETHING_ELSE
        data = b""
      members.append(ArchiveMember(stored_name, relative_name, kind, len(data), compute_sha256_hexadecimal_of_bytes(data), (int(member.mtime),), member.mode))
      if kind == KIND_OF_A_MEMBER_THAT_IS_A_FILE and is_a_member_whose_text_the_checks_read(relative_name):
        texts[relative_name] = data.decode("utf-8")
      for rule_name in find_the_problems_in_the_bytes_of_a_member(data):
        findings.append((stored_name, rule_name))
      if kind == KIND_OF_A_MEMBER_THAT_IS_A_FILE:
        without_the_label = is_a_vector_file_of_keys_that_does_not_say_test_data(relative_name, data)
        if without_the_label is not None:
          vector_files_without_the_label.append(without_the_label)
  return ArchiveView(label, path.name, path.stat().st_size, compute_sha256_hexadecimal_of_file(path), tuple(members), texts, tuple(findings), tuple(vector_files_without_the_label))


def list_the_directory_entries_of_the_files_below(directory: Path) -> List[str]:
  """The relative POSIX paths of every file below the directory, without `__pycache__` directories, sorted."""
  found: List[str] = []
  for path in sorted(directory.rglob("*")):
    if path.is_file() and "__pycache__" not in path.relative_to(directory).parts:
      found.append(path.relative_to(directory).as_posix())
  return found


def match_a_relative_path_against_a_pattern_whose_star_stays_inside_one_segment(relative_path: str, pattern: str) -> bool:
  path_segments = relative_path.split("/")
  pattern_segments = pattern.split("/")
  return len(path_segments) == len(pattern_segments) and all(fnmatch.fnmatchcase(path_segment, pattern_segment) for path_segment, pattern_segment in zip(path_segments, pattern_segments))


def is_a_file_that_the_manifest_of_the_source_distribution_excludes_everywhere(relative_path: str) -> bool:
  return "__pycache__" in relative_path.split("/") or relative_path.endswith(SUFFIXES_OF_FILES_THAT_NO_ARCHIVE_MAY_HOLD)


def expected_members_of_the_wheel(export_root: Path, version: str) -> Dict[str, Optional[Path]]:
  """member name -> the file of the export that the member must equal byte for byte (None for the metadata files that the build writes)."""
  expected: Dict[str, Optional[Path]] = {}
  package_directory = export_root / "python" / NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY
  for relative_path in list_the_directory_entries_of_the_files_below(package_directory):
    if relative_path.endswith(".py") or match_a_relative_path_against_a_pattern_whose_star_stays_inside_one_segment(relative_path, "proving/node_worker/*.mjs"):
      expected[f"{NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}/{relative_path}"] = package_directory / relative_path
  for source_directory_name, directory_name_inside_the_package, patterns in TREES_THAT_THE_WHEEL_COPIES_INTO_THE_PACKAGE:
    source_tree = export_root / source_directory_name
    for relative_path in list_the_directory_entries_of_the_files_below(source_tree):
      if any(match_a_relative_path_against_a_pattern_whose_star_stays_inside_one_segment(relative_path, pattern) for pattern in patterns):
        expected[f"{NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}/{directory_name_inside_the_package}/{relative_path}"] = source_tree / relative_path
  distribution_information = f"{NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}-{version}.dist-info"
  for name in ("METADATA", "WHEEL", "RECORD", "top_level.txt"):
    expected[f"{distribution_information}/{name}"] = None
  # PEP 639: the build copies the file that `license-files` of pyproject.toml names (LICENSE) into the dist-info directory of the wheel, byte for byte.
  expected[f"{distribution_information}/licenses/LICENSE"] = export_root / "LICENSE"
  return expected


def expected_members_of_the_source_distribution(export_root: Path) -> Dict[str, Optional[Path]]:
  expected: Dict[str, Optional[Path]] = {}
  for name in FILES_AT_THE_ROOT_THAT_THE_SOURCE_DISTRIBUTION_HOLDS:
    expected[name] = export_root / name
  for directory_name in DIRECTORIES_THAT_THE_SOURCE_DISTRIBUTION_HOLDS_WHOLE:
    for relative_path in list_the_directory_entries_of_the_files_below(export_root / directory_name):
      if not is_a_file_that_the_manifest_of_the_source_distribution_excludes_everywhere(relative_path):
        expected[f"{directory_name}/{relative_path}"] = export_root / directory_name / relative_path
  for relative_path in list_the_directory_entries_of_the_files_below(export_root / "parameters"):
    if not is_a_file_that_the_manifest_of_the_source_distribution_excludes_everywhere(relative_path) and any(
        fnmatch.fnmatchcase(relative_path.split("/")[-1], pattern) for pattern in PATTERNS_OF_THE_FILES_OF_THE_PARAMETER_DIRECTORIES_THAT_THE_SOURCE_DISTRIBUTION_HOLDS):
      expected[f"parameters/{relative_path}"] = export_root / "parameters" / relative_path
  for name in FILES_THAT_THE_BUILD_WRITES_INTO_THE_SOURCE_DISTRIBUTION:
    expected[name] = None
  return expected


def expand_the_files_patterns_of_a_package_json(export_root: Path, files_patterns: Sequence[str]) -> List[str]:
  """The files that `npm pack` takes for the `files` list of package.json, worked out here without npm: a pattern is expanded one path segment at a time (a `*` stays inside the segment), a
  directory that a pattern names brings every file below it; npm adds package.json, the README and the licence files of the root itself."""
  found = set()
  for pattern in files_patterns:
    candidates: List[Path] = [Path(".")]
    for segment in pattern.split("/"):
      next_candidates: List[Path] = []
      for base in candidates:
        directory = export_root / base
        if not directory.is_dir():
          continue
        for entry in sorted(directory.iterdir()):
          if fnmatch.fnmatchcase(entry.name, segment):
            next_candidates.append(base / entry.name)
      candidates = next_candidates
    for match in candidates:
      path = export_root / match
      if path.is_file():
        found.add(match.as_posix())
      elif path.is_dir():
        for relative_path in list_the_directory_entries_of_the_files_below(path):
          found.add((match / relative_path).as_posix())
  found.add("package.json")
  for entry in sorted(export_root.iterdir()):
    if entry.is_file() and re.match(r"(?i)^(readme|licen[cs]e|notice)(\.[a-z0-9]+)?$", entry.name):
      found.add(entry.name)
  return sorted(found)


def normalize_a_python_distribution_name(name: str) -> str:
  return re.sub(r"[-_.]+", "-", name).lower()


def read_the_exact_pins_of_a_requirements_file(requirements_text: str) -> Dict[str, str]:
  """`name==version` lines (a marker after `;` and a comment after `#` are ignored) -> {normalized name: version}."""
  pins: Dict[str, str] = {}
  for raw_line in requirements_text.splitlines():
    line = raw_line.split("#", 1)[0].strip()
    match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;]+)", line)
    if match:
      pins[normalize_a_python_distribution_name(match.group(1))] = match.group(2)
  return pins


def parse_the_core_metadata_of_a_python_distribution(metadata_text: str) -> email.message.Message:
  return email.parser.Parser().parsestr(metadata_text)


def split_a_requires_dist_entry(entry: str) -> Tuple[str, str, str]:
  """`py_ecc==8.0.0` -> ("py-ecc", "==8.0.0", ""); `oneid==4.0.0; extra == "oneid"` -> ("oneid", "==4.0.0", 'extra == "oneid"')."""
  requirement, _separator, marker = entry.partition(";")
  match = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(.*?)\s*$", requirement)
  if not match:
    raise AssertionError(f"cannot read the requirement {entry!r}")
  return normalize_a_python_distribution_name(match.group(1)), match.group(2).replace(" ", ""), marker.strip()


def read_the_licence_that_the_draft_states(draft_text: str) -> Optional[str]:
  """The text of the `Licensing` entry of the implementation status of the draft (`<dt>Licensing</dt><dd>GNU General Public License, version 3 only.</dd>`), or None when the draft has no such entry."""
  match = re.search(r"<dt>\s*Licensing\s*</dt>\s*<dd>(.*?)</dd>", draft_text, re.DOTALL)
  if not match:
    return None
  return " ".join(re.sub(r"<[^>]+>", "", match.group(1)).split())


def make_the_record_text_of_a_wheel(contents: Dict[str, bytes], name_of_the_record: str) -> str:
  lines = []
  for name, data in contents.items():
    if name == name_of_the_record:
      continue
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    lines.append(f"{name},sha256={digest},{len(data)}")
  lines.append(f"{name_of_the_record},,")
  return "\n".join(lines) + "\n"


def rewrite_a_wheel_with_planted_defects(source_wheel: Path, destination_wheel: Path, replace_members: Optional[Dict[str, bytes]] = None, drop_members: Sequence[str] = (),
                                         add_members: Optional[Dict[str, bytes]] = None, add_symbolic_links: Optional[Dict[str, str]] = None, keep_the_record_consistent: bool = True) -> None:
  """Writes a copy of the wheel with the defects planted. With `keep_the_record_consistent` the RECORD file is made again for what the copy holds, so that only the planted defect is wrong
  (and not also the hashes of RECORD); the planted symbolic links are written into the archive as links (the unpacking tools of pip would refuse or follow them)."""
  with zipfile.ZipFile(source_wheel) as source:
    contents: Dict[str, bytes] = {}
    date_time = source.infolist()[0].date_time
    for information in source.infolist():
      if information.filename.endswith("/"):
        continue
      contents[information.filename] = source.read(information)
  for name in drop_members:
    if name not in contents:
      raise AssertionError(f"the planted defect drops {name}, which the wheel does not hold: the defect would be void")
    del contents[name]
  for name, data in (replace_members or {}).items():
    if name not in contents:
      raise AssertionError(f"the planted defect replaces {name}, which the wheel does not hold: the defect would be void")
    contents[name] = data
  for name, data in (add_members or {}).items():
    contents[name] = data
  symbolic_links = dict(add_symbolic_links or {})
  for name, target in symbolic_links.items():
    contents[name] = target.encode("utf-8")
  record_names = [name for name in contents if name.endswith(".dist-info/RECORD")]
  if keep_the_record_consistent and len(record_names) == 1:
    contents[record_names[0]] = make_the_record_text_of_a_wheel(contents, record_names[0]).encode("utf-8")
  with zipfile.ZipFile(destination_wheel, mode="w", compression=zipfile.ZIP_DEFLATED) as destination:
    for name, data in contents.items():
      information = zipfile.ZipInfo(name, date_time=date_time)
      information.compress_type = zipfile.ZIP_DEFLATED
      information.create_system = 3
      information.external_attr = ((stat.S_IFLNK | 0o777) if name in symbolic_links else (stat.S_IFREG | 0o644)) << 16
      destination.writestr(information, data)


def rewrite_a_gzip_tar_archive_with_planted_defects(source_archive: Path, destination_archive: Path, replace_members: Optional[Dict[str, bytes]] = None, drop_members: Sequence[str] = (),
                                                    add_members: Optional[Dict[str, bytes]] = None, add_symbolic_links: Optional[Dict[str, str]] = None,
                                                    add_members_outside_the_top_directory: Optional[Dict[str, bytes]] = None) -> None:
  """The names of the members are the names WITHOUT the top directory (`package.json` for `package/package.json`)."""
  buffered_members: List[Tuple[tarfile.TarInfo, bytes]] = []
  with tarfile.open(source_archive, mode="r:gz") as source:
    stored_members = source.getmembers()
    top_directory = stored_members[0].name.split("/")[0]
    time_of_the_members = int(stored_members[0].mtime)
    names_seen = set()
    for member in stored_members:
      relative_name = "" if member.name == top_directory else member.name[len(top_directory) + 1:]
      names_seen.add(relative_name)
      if relative_name in drop_members:
        continue
      data = source.extractfile(member).read() if member.isreg() else b""
      if relative_name in (replace_members or {}):
        data = (replace_members or {})[relative_name]
        member.size = len(data)
      buffered_members.append((member, data))
    for name in list(drop_members) + list((replace_members or {}).keys()):
      if name not in names_seen:
        raise AssertionError(f"the planted defect names {name}, which the archive does not hold: the defect would be void")
  for name, data in (add_members or {}).items():
    information = tarfile.TarInfo(f"{top_directory}/{name}")
    information.size = len(data)
    information.mtime = time_of_the_members
    information.mode = 0o644
    buffered_members.append((information, data))
  for name, data in (add_members_outside_the_top_directory or {}).items():
    information = tarfile.TarInfo(name)
    information.size = len(data)
    information.mtime = time_of_the_members
    information.mode = 0o644
    buffered_members.append((information, data))
  for name, target in (add_symbolic_links or {}).items():
    information = tarfile.TarInfo(f"{top_directory}/{name}")
    information.type = tarfile.SYMTYPE
    information.linkname = target
    information.mtime = time_of_the_members
    information.mode = 0o777
    buffered_members.append((information, b""))
  with tarfile.open(destination_archive, mode="w:gz") as destination:
    for information, data in buffered_members:
      destination.addfile(information, io.BytesIO(data) if information.isreg() else None)
