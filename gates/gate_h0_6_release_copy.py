"""Phase 0 gate H0.6 RELEASE COPY -- the release tool copies only what the manifest names, never touches .git or the human's files, never pushes,
and refuses secrets, conflicts and unsafe selections.
RUN PRECONDITIONS: project virtualenv python. No network. Everything except check 12 happens in temporary directories.

Component under test: tools/release_to_github_directory.py, driven only through its command line (exactly as `make release` does).

Checks (all GATED):
  1. dry run: lists the planned additions, exits 0, and the destination (including its .git directory) is byte-for-byte unchanged and no ledger exists.
  2. real release: manifest-selected files arrive byte-identical; excluded files (build/, node_modules/, __pycache__/, virtualenvs, *.zkey) do not;
     the human's README.md (mode 0600) and an unrelated human file are unchanged; the whole .git directory is unchanged; the tool exits 0.
  3. a second release changes nothing (exit 0, every file reported SAME, modification times unchanged).
  4. a changed source file is UPDATED; a source file removed from the selection is REMOVED from the destination (it was unchanged since the release);
     an empty directory left behind is removed.
  5. a destination file edited by the human since the release, whose source also changed, is a CONFLICT: exit 3 and nothing at all is written
     (not even the other planned changes).
  6. a destination file that exists, differs and was not put there by the tool is a CONFLICT: exit 3, nothing written.
  7. a stale file that the human edited is KEPT (not deleted) when its source disappears.
  8. secrets: a planted fake GitHub token, a planted private key block and a planted fake AWS key id each make the release exit 4 with nothing written, and
     the report does not contain the planted text.
  9. unsafe selections are refused with exit 2: a symbolic link; a path inside .git; a destination that does not exist; a destination inside the source tree.
 10. README.md is never written even if a manifest selects it and the source has a different README.md.
 11. the tool's source imports no subprocess module and contains no network or git-push code.
 12. the real manifest on the real tree (dry run into an empty temporary destination): exit 0; selects files from spec/, circuits/, python/, tools/ and
     gates/; selects none of the internal working documents (STATUS, JOURNAL, DECISIONS, ENVIRONMENT, PHASE_GATES, Request_Decisions, release/,
     evidence/, build/) and the secret scan is green over the whole real selection, and the parameter files of the real tree equal their records (check 13 on the real tree).
 13. DECISIONS F46 (added 2026-12-16: the decision said "The release tool refuses to publish a tree whose recorded parameter hashes do not match the files it finds" and nothing built it
     or tested it until now): in temporary trees with one parameters/<set>/ directory (record, verification key, witness calculator, proving key): all files equal their record -> exit 0,
     the proving key is not copied; the verification key changed -> exit 5 (also in a dry run), the file is named, nothing written, no ledger, no file content in the report; the EXCLUDED
     proving key changed -> exit 5; the proving key absent from the tree -> exit 0; a record that is not JSON, or has no installed_files_sha256 member -> exit 5.

14. DECISIONS F74 (added 2026-12-19): the manifest member files_published_under_their_own_name_from_a_different_source_file publishes the bytes of another file of the tree under a path: in temporary
    trees, the substitute arrives under the path, the file of that name is never published (its text is nowhere in the destination, a change of it changes nothing, a change of the substitute is an UPDATE), the
    ledger holds the hash of the published bytes, a second release is all SAME, and the control without the entries publishes the file of that name; a forbidden string in the substitute -> exit 6 (either string),
    nothing written; no list of forbidden strings, an absent or symbolic-link substitute, a path that leaves the tree, a path mapped to itself, a human-owned path, an empty forbidden string -> exit 2.
15. DECISIONS F74, the real files: release/public_files/Makefile and the Makefile of the master tree agree in every shared target (prerequisites and recipe lines) and variable and differ only by the six master-only
    targets and three master-only variables named in this gate, the comparison is first tried on six planted damages (each must be found), the manifest no longer lists the master Makefile, the targets that the
    workflow and the gates need exist in the published Makefile, and no published README, other Markdown or workflow tells a reader to run one of the master-only targets.

Artifact: evidence/phase_h0_6_release_copy.json
Approximate runtime: about 30 seconds (check 12 hashes the real proving keys, 1.5 GB in all).
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402

TOOL_PATH = PROJECT_ROOT / "tools" / "release_to_github_directory.py"

# Planted secrets are assembled from pieces so that this very file does not contain a complete match of any secret rule.
PLANTED_FAKE_GITHUB_TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
PLANTED_FAKE_PRIVATE_KEY_LINE = "-----BEGIN " + "RSA PRIVATE " + "KEY-----"
PLANTED_FAKE_AWS_KEY_ID = "AK" + "IA" + "ABCDEFGHIJKLMNOP"

MANIFEST_FOR_TEMPORARY_TREES = {
  "include": ["a_module.py", "docs/**", "spec/**", "README.md", "tools/**"],
  "exclude": ["**/__pycache__/**", "**/*.pyc", "**/node_modules/**", "**/.venv*/**", "**/*.zkey"],
  "destination_paths_owned_by_the_human_and_never_written_or_deleted": ["README.md"],
}


def snapshot_directory(directory_path):
  snapshot = {}
  for directory, _, file_names in os.walk(directory_path):
    for file_name in file_names:
      path = Path(directory) / file_name
      relative = str(path.relative_to(directory_path))
      status = path.lstat()
      snapshot[relative] = (hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() and not path.is_symlink() else "symlink",
                            status.st_mode, status.st_mtime_ns)
  return snapshot


def write_file(path, text, mode=0o644):
  path.parent.mkdir(parents=True, exist_ok=True)
  path.write_text(text)
  os.chmod(path, mode)


def make_source_tree(source_root):
  write_file(source_root / "a_module.py", "print('a')\n")
  write_file(source_root / "docs" / "guide.md", "guide\n")
  write_file(source_root / "spec" / "constants.json", "{}\n")
  write_file(source_root / "tools" / "helper.py", "print('helper')\n", 0o755)
  write_file(source_root / "STATUS.md", "internal working document\n")
  write_file(source_root / "build" / "ignored.txt", "build output\n")
  write_file(source_root / "node_modules" / "pkg" / "ignored.js", "x\n")
  write_file(source_root / ".venv39" / "bin" / "python", "x\n")
  write_file(source_root / "docs" / "__pycache__" / "x.pyc", "x\n")
  write_file(source_root / "docs" / "big.zkey", "x\n")
  manifest_path = source_root / "release_manifest_for_the_gate.json"
  manifest_path.write_text(json.dumps(MANIFEST_FOR_TEMPORARY_TREES))
  return manifest_path


def make_destination(destination):
  write_file(destination / ".git" / "HEAD", "ref: refs/heads/main\n")
  write_file(destination / ".git" / "config", '[remote "origin"]\n\turl = https://example.invalid/not-a-real-remote.git\n')
  write_file(destination / ".git" / "refs" / "heads" / "main", "0123456789012345678901234567890123456789\n")
  write_file(destination / "README.md", "HUMAN README -- never overwritten\n", 0o600)
  write_file(destination / "notes_from_the_human.txt", "keep me\n")


def run_tool(source_root, destination, manifest_path, ledger_path, extra_arguments=()):
  completed = subprocess.run(
    [sys.executable, str(TOOL_PATH), "--source-root", str(source_root), "--destination", str(destination), "--manifest", str(manifest_path),
     "--ledger", str(ledger_path)] + list(extra_arguments), capture_output=True, text=True, timeout=120)
  return completed.returncode, completed.stdout + completed.stderr


def require(condition, message):
  if not condition:
    raise AssertionError(message)


CONTENT_OF_THE_PARAMETER_FILES_OF_THE_TEMPORARY_SET = {
  "verification_key.json": '{"stands_for": "a verification key"}\n',
  "circuit.wasm": "stands for a witness calculator\n",
  "circuit.zkey": "stands for a big proving key that the manifest leaves out\n",
}


def make_a_source_tree_with_one_parameter_set(source_root, destination, record_text_override=None):
  """The tree of make_source_tree plus parameters/set_a/ whose record equals its three files (unless the caller passes the text of another record); the manifest also names parameters/**.
  Returns (manifest_path, parameter_directory)."""
  manifest_path = make_source_tree(source_root)
  manifest_path.write_text(json.dumps(dict(MANIFEST_FOR_TEMPORARY_TREES, include=MANIFEST_FOR_TEMPORARY_TREES["include"] + ["parameters/**"])))
  make_destination(destination)
  parameter_directory = source_root / "parameters" / "set_a"
  for file_name, text in CONTENT_OF_THE_PARAMETER_FILES_OF_THE_TEMPORARY_SET.items():
    write_file(parameter_directory / file_name, text)
  record = {"record_format": "airs-zkpr-parameter-files-record-v1",
            "installed_files_sha256": {file_name: hashlib.sha256(text.encode()).hexdigest() for file_name, text in CONTENT_OF_THE_PARAMETER_FILES_OF_THE_TEMPORARY_SET.items()}}
  write_file(parameter_directory / "parameter_files_record.json", json.dumps(record) if record_text_override is None else record_text_override)
  return manifest_path, parameter_directory


def run_the_cases_of_check_13_parameter_files_against_their_records():
  """Returns the exit code of every case by its description."""
  exit_codes_by_description = {}
  markers_of_the_file_contents = [text.strip() for text in CONTENT_OF_THE_PARAMETER_FILES_OF_THE_TEMPORARY_SET.values()]

  def run_one_case(description, damage_the_set, extra_arguments, expected_exit_code, name_that_the_report_must_hold, record_text_override=None):
    with tempfile.TemporaryDirectory() as temporary_name:
      temporary_root = Path(temporary_name)
      source_root = temporary_root / "source"
      destination = temporary_root / "destination"
      source_root.mkdir()
      destination.mkdir()
      manifest_path, parameter_directory = make_a_source_tree_with_one_parameter_set(source_root, destination, record_text_override)
      damage_the_set(parameter_directory)
      ledger_path = temporary_root / "ledger.json"
      snapshot_before = snapshot_directory(destination)
      exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path, extra_arguments)
      print(f"      {description}: exit {exit_code}")
      require(exit_code == expected_exit_code, f"{description}: expected exit {expected_exit_code}, got {exit_code}: {output[-400:]}")
      if expected_exit_code == 5:
        require("PARAMETER FILE REFUSED" in output and name_that_the_report_must_hold in output, f"{description}: the report does not name {name_that_the_report_must_hold}: {output[-400:]}")
        require(snapshot_directory(destination) == snapshot_before and not ledger_path.exists(), f"{description}: something was written although the release was refused")
        require(not any(marker in output for marker in markers_of_the_file_contents), f"{description}: the report holds the content of a parameter file")
      else:
        require("PARAMETER FILE REFUSED" not in output, f"{description}: refused although nothing is wrong: {output[-400:]}")
        copied_directory = destination / "parameters" / "set_a"
        require((copied_directory / "verification_key.json").is_file() and (copied_directory / "parameter_files_record.json").is_file() and (copied_directory / "circuit.wasm").is_file(),
                f"{description}: the verification key, the record and the witness calculator were not copied")
        require(not (copied_directory / "circuit.zkey").exists(), f"{description}: the proving key was copied although the manifest leaves it out")
      exit_codes_by_description[description] = exit_code

  def change_the_text_of_a_file(file_name, new_text):
    return lambda parameter_directory: (parameter_directory / file_name).write_text(new_text)

  run_one_case("all files equal their record", lambda parameter_directory: None, [], 0, "")
  run_one_case("the verification key was changed", change_the_text_of_a_file("verification_key.json", '{"stands_for": "another verification key"}\n'), [], 5, "parameters/set_a/verification_key.json")
  run_one_case("the verification key was changed (dry run)", change_the_text_of_a_file("verification_key.json", '{"stands_for": "another verification key"}\n'), ["--dry-run"], 5,
               "parameters/set_a/verification_key.json")
  run_one_case("the witness calculator was changed", change_the_text_of_a_file("circuit.wasm", "stands for another witness calculator\n"), [], 5, "parameters/set_a/circuit.wasm")
  run_one_case("the proving key (left out of the copy) was changed", change_the_text_of_a_file("circuit.zkey", "stands for another proving key\n"), [], 5, "parameters/set_a/circuit.zkey")
  run_one_case("the proving key is absent from the tree", lambda parameter_directory: (parameter_directory / "circuit.zkey").unlink(), [], 0, "")
  run_one_case("the record is not JSON", lambda parameter_directory: None, [], 5, "parameters/set_a/parameter_files_record.json", record_text_override="this is not json\n")
  run_one_case("the record has no installed_files_sha256 member", lambda parameter_directory: None, [], 5, "parameters/set_a/parameter_files_record.json",
               record_text_override='{"record_format": "airs-zkpr-parameter-files-record-v1"}\n')
  return exit_codes_by_description


PRIVATE_TEXT_OF_THE_SUBSTITUTED_FILE_IN_THE_TEMPORARY_TREE = "PRIVATE-TEXT-THAT-MUST-NEVER-BE-PUBLISHED"
PUBLIC_TEXT_OF_THE_SUBSTITUTE_FILE_IN_THE_TEMPORARY_TREE = "public text of the substitute file\n"
SUBSTITUTION_ENTRIES_OF_THE_TEMPORARY_MANIFEST = {
  "files_published_under_their_own_name_from_a_different_source_file": {"Makefile": "release/public_files/Makefile"},
  "strings_that_a_substituted_source_file_must_not_contain": [PRIVATE_TEXT_OF_THE_SUBSTITUTED_FILE_IN_THE_TEMPORARY_TREE, "../../"],
}


def run_the_cases_of_check_14_substituted_source_files():
  """DECISIONS F74: the manifest can publish the bytes of another file of the master tree under a path (the Makefile). Returns the exit code of every case by its description.
  Each case runs in a temporary tree whose Makefile holds a private marker and whose release/public_files/Makefile holds the public text."""
  exit_codes_by_description = {}

  def run_one_case(description, change_the_manifest, change_the_tree, expected_exit_code, text_that_the_report_must_hold=""):
    with tempfile.TemporaryDirectory() as temporary_name:
      temporary_root = Path(temporary_name)
      source_root = temporary_root / "source"
      destination = temporary_root / "destination"
      source_root.mkdir()
      destination.mkdir()
      manifest_path = make_source_tree(source_root)
      make_destination(destination)
      write_file(source_root / "Makefile", f"# {PRIVATE_TEXT_OF_THE_SUBSTITUTED_FILE_IN_THE_TEMPORARY_TREE}\n")
      write_file(source_root / "release" / "public_files" / "Makefile", PUBLIC_TEXT_OF_THE_SUBSTITUTE_FILE_IN_THE_TEMPORARY_TREE)
      manifest = dict(MANIFEST_FOR_TEMPORARY_TREES, include=MANIFEST_FOR_TEMPORARY_TREES["include"] + ["Makefile"],
                      **json.loads(json.dumps(SUBSTITUTION_ENTRIES_OF_THE_TEMPORARY_MANIFEST)))  # a copy: the cases below change the nested entries
      change_the_manifest(manifest)
      manifest_path.write_text(json.dumps(manifest))
      change_the_tree(source_root)
      ledger_path = temporary_root / "ledger.json"
      snapshot_before = snapshot_directory(destination)
      exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path)
      print(f"      {description}: exit {exit_code}")
      require(exit_code == expected_exit_code, f"{description}: expected exit {expected_exit_code}, got {exit_code}: {output[-500:]}")
      require(text_that_the_report_must_hold in output, f"{description}: the report does not hold {text_that_the_report_must_hold!r}: {output[-500:]}")
      if expected_exit_code == 0:
        require((destination / "Makefile").read_text() == PUBLIC_TEXT_OF_THE_SUBSTITUTE_FILE_IN_THE_TEMPORARY_TREE, f"{description}: the published Makefile is not the substitute file")
        everything_published = b"".join(path.read_bytes() for path in destination.rglob("*") if path.is_file() and ".git" not in path.parts)
        require(PRIVATE_TEXT_OF_THE_SUBSTITUTED_FILE_IN_THE_TEMPORARY_TREE.encode() not in everything_published, f"{description}: the private text reached the destination")
        require(not (destination / "release").exists(), f"{description}: the folder of the substitute file was published under its own name")
        ledger_hashes = json.loads(ledger_path.read_text())["files"]
        require(ledger_hashes.get("Makefile") == hashlib.sha256(PUBLIC_TEXT_OF_THE_SUBSTITUTE_FILE_IN_THE_TEMPORARY_TREE.encode()).hexdigest(), f"{description}: the ledger does not hold the hash of the published file")
        exit_code_again, output_again = run_tool(source_root, destination, manifest_path, ledger_path)
        require(exit_code_again == 0 and "SAME=" in output_again and "UPDATE" not in output_again and "ADD" not in output_again, f"{description}: a second release changed something: {output_again[-300:]}")
        write_file(source_root / "Makefile", "# another private text\n")
        exit_code_private, output_private = run_tool(source_root, destination, manifest_path, ledger_path)
        require(exit_code_private == 0 and "UPDATE" not in output_private, f"{description}: a change of the private file changed the release: {output_private[-300:]}")
        write_file(source_root / "release" / "public_files" / "Makefile", "changed public text\n")
        exit_code_public, output_public = run_tool(source_root, destination, manifest_path, ledger_path)
        require(exit_code_public == 0 and "UPDATE      Makefile" in output_public and (destination / "Makefile").read_text() == "changed public text\n",
                f"{description}: a change of the substitute file was not published: {output_public[-300:]}")
      else:
        require(snapshot_directory(destination) == snapshot_before and not ledger_path.exists(), f"{description}: something was written although the release was refused")
        require(PRIVATE_TEXT_OF_THE_SUBSTITUTED_FILE_IN_THE_TEMPORARY_TREE not in output, f"{description}: the report holds the private text")
      exit_codes_by_description[description] = exit_code

  def do_nothing(_unused):
    return None

  def without_the_substitution(manifest):
    for member_name in SUBSTITUTION_ENTRIES_OF_THE_TEMPORARY_MANIFEST:
      manifest.pop(member_name)

  run_one_case("the substitute file is published under the name, and the private file is never published", do_nothing, do_nothing, 0, "ADD         Makefile")
  # control: without the substitution entries the same tree publishes the file of that name, which is what the entries change
  with tempfile.TemporaryDirectory() as temporary_name:
    temporary_root = Path(temporary_name)
    source_root = temporary_root / "source"
    destination = temporary_root / "destination"
    source_root.mkdir()
    destination.mkdir()
    manifest_path = make_source_tree(source_root)
    make_destination(destination)
    write_file(source_root / "Makefile", f"# {PRIVATE_TEXT_OF_THE_SUBSTITUTED_FILE_IN_THE_TEMPORARY_TREE}\n")
    manifest_path.write_text(json.dumps(dict(MANIFEST_FOR_TEMPORARY_TREES, include=MANIFEST_FOR_TEMPORARY_TREES["include"] + ["Makefile"])))
    exit_code, output = run_tool(source_root, destination, manifest_path, temporary_root / "ledger.json")
    print(f"      control, no substitution entries: exit {exit_code}")
    require(exit_code == 0 and PRIVATE_TEXT_OF_THE_SUBSTITUTED_FILE_IN_THE_TEMPORARY_TREE in (destination / "Makefile").read_text(), "control: without the entries the file of that name must be published")
    exit_codes_by_description["control without the substitution entries"] = exit_code
  run_one_case("the substitute file holds a forbidden string", do_nothing,
               lambda source_root: write_file(source_root / "release" / "public_files" / "Makefile", f"# see {PRIVATE_TEXT_OF_THE_SUBSTITUTED_FILE_IN_THE_TEMPORARY_TREE}\n"), 6, "FORBIDDEN TEXT REFUSED: Makefile")
  run_one_case("the substitute file holds the second forbidden string", do_nothing,
               lambda source_root: write_file(source_root / "release" / "public_files" / "Makefile", "# ../../elsewhere\n"), 6, "string number 2")
  run_one_case("a substitution without a list of forbidden strings", lambda manifest: manifest.pop("strings_that_a_substituted_source_file_must_not_contain"), do_nothing, 2, "lists no strings")
  run_one_case("the substitute file is absent", do_nothing, lambda source_root: (source_root / "release" / "public_files" / "Makefile").unlink(), 2, "is not a regular file")
  run_one_case("the substitute file is a symbolic link", do_nothing,
               lambda source_root: ((source_root / "release" / "public_files" / "Makefile").unlink(), os.symlink("/etc/hostname", source_root / "release" / "public_files" / "Makefile")), 2, "is a symbolic link")
  run_one_case("a source path that leaves the tree", lambda manifest: manifest["files_published_under_their_own_name_from_a_different_source_file"].update({"Makefile": "../outside"}), do_nothing, 2, "not a plain relative path")
  run_one_case("a path mapped to itself", lambda manifest: manifest["files_published_under_their_own_name_from_a_different_source_file"].update({"Makefile": "Makefile"}), do_nothing, 2, "to itself")
  run_one_case("a substitution of the path that the human owns", lambda manifest: manifest["files_published_under_their_own_name_from_a_different_source_file"].update({"README.md": "Makefile"}), do_nothing, 2,
               "excludes or leaves to the human")
  run_one_case("an empty forbidden string", lambda manifest: manifest.update({"strings_that_a_substituted_source_file_must_not_contain": [""]}), do_nothing, 2, "non-empty text")
  return exit_codes_by_description


# The targets and variables of the Makefile of the master tree that the published Makefile does not have, and that the published READMEs and the workflow must therefore never name.
TARGETS_ONLY_THE_MASTER_MAKEFILE_HAS = frozenset({
  "contract-status", "contract-status-check", "release-dry-run", "release", "overwrite-release-readme-with-master-readme", "preview-overwrite-of-release-readme-with-master-readme"})
VARIABLES_ONLY_THE_MASTER_MAKEFILE_HAS = frozenset({"RELEASE_DIRECTORY", "MASTER_README_FILE_IN_THIS_TREE", "README_FILE_IN_RELEASE_DIRECTORY"})
TARGET_THAT_BOTH_MAKEFILES_HAVE_WITH_THEIR_OWN_TEXT = "help"


def read_the_rules_and_the_variables_of_a_makefile(makefile_text):
  """Returns ({target: (prerequisites_text, [recipe lines])}, {variable name: value text}). Recipe lines are the lines that begin with a tab, up to the next line that does not."""
  rules = {}
  variables = {}
  current_targets = []
  for line in makefile_text.split("\n"):
    if line.startswith("\t"):
      for target in current_targets:
        rules[target][1].append(line)
      continue
    if line.strip() == "":
      continue
    current_targets = []
    variable_match = re.match(r"^([A-Za-z_][A-Za-z_0-9]*)\s*(?::=|\?=|=)\s*(.*)$", line)
    if variable_match:
      variables[variable_match.group(1)] = variable_match.group(2)
      continue
    rule_match = re.match(r"^([^\s#:=][^:=]*?)\s*:(?!=)\s*(.*)$", line)
    if rule_match and not rule_match.group(1).startswith("."):
      current_targets = rule_match.group(1).split()
      for target in current_targets:
        rules[target] = (rule_match.group(2), [])
  return rules, variables


def list_the_problems_of_a_published_makefile_against_the_master_makefile(published_text, master_text):
  """Every target and variable that the two Makefiles share must be the same (prerequisites and recipe lines, value of the variable); the master has exactly the targets and the variables above in
  addition; the published one has nothing of its own except the text of `help`. Descriptions name targets and variables, never file content other than that."""
  problems = []
  published_rules, published_variables = read_the_rules_and_the_variables_of_a_makefile(published_text)
  master_rules, master_variables = read_the_rules_and_the_variables_of_a_makefile(master_text)
  for target, (prerequisites, recipe_lines) in sorted(published_rules.items()):
    if target not in master_rules:
      problems.append(f"the published Makefile has the target {target}, which the master Makefile does not have")
    elif target != TARGET_THAT_BOTH_MAKEFILES_HAVE_WITH_THEIR_OWN_TEXT and (prerequisites, recipe_lines) != master_rules[target]:
      problems.append(f"the target {target} differs between the published and the master Makefile (prerequisites or recipe)")
  missing_from_the_published = set(master_rules) - set(published_rules)
  if missing_from_the_published != set(TARGETS_ONLY_THE_MASTER_MAKEFILE_HAS):
    problems.append(f"the master targets that the published Makefile lacks are {sorted(missing_from_the_published)}, not the expected {sorted(TARGETS_ONLY_THE_MASTER_MAKEFILE_HAS)}")
  for name, value in sorted(published_variables.items()):
    if name not in master_variables:
      problems.append(f"the published Makefile has the variable {name}, which the master Makefile does not have")
    elif value != master_variables[name]:
      problems.append(f"the variable {name} differs between the published and the master Makefile")
  missing_variables = set(master_variables) - set(published_variables)
  if missing_variables != set(VARIABLES_ONLY_THE_MASTER_MAKEFILE_HAS):
    problems.append(f"the master variables that the published Makefile lacks are {sorted(missing_variables)}, not the expected {sorted(VARIABLES_ONLY_THE_MASTER_MAKEFILE_HAS)}")
  return problems


EXPRESSION_THAT_FINDS_A_NAMED_TARGET_OF_THE_MASTER_MAKEFILE_ONLY = re.compile(
  r"\bmake\s+(?:[A-Za-z_0-9]+=\S+\s+)*(" + "|".join(re.escape(name) for name in sorted(TARGETS_ONLY_THE_MASTER_MAKEFILE_HAS)) + r")(?![A-Za-z0-9-])")


def list_the_files_that_name_a_target_that_the_published_makefile_lacks():
  """The published README files, the other Markdown of the published directories and the workflow must not tell a reader to run a target that only the master Makefile has."""
  expression = EXPRESSION_THAT_FINDS_A_NAMED_TARGET_OF_THE_MASTER_MAKEFILE_ONLY
  paths = [PROJECT_ROOT / "github-README.md"]
  for directory_name in ("recipes", "docs", "parameters", "spec", "circuits", "prototypes", "vectors", "python", "javascript"):
    paths.extend(sorted((PROJECT_ROOT / directory_name).rglob("*.md")))
  paths.extend(sorted((PROJECT_ROOT / ".github").rglob("*.yml")))
  problems = []
  for path in paths:
    if "node_modules" in path.parts:
      continue
    found = expression.search(path.read_text(encoding="utf-8", errors="replace"))
    if found:
      problems.append(f"{path.relative_to(PROJECT_ROOT).as_posix()} tells the reader to run `make {found.group(1)}`, which the published Makefile does not have")
  return problems


def run_the_cases_of_check_15_the_published_makefile_of_the_real_tree():
  """DECISIONS F74: the real published Makefile (release/public_files/Makefile) against the real master Makefile; the comparison itself is tried on planted damage first."""
  master_text = (PROJECT_ROOT / "Makefile").read_text(encoding="utf-8")
  published_text = (PROJECT_ROOT / "release" / "public_files" / "Makefile").read_text(encoding="utf-8")
  manifest = json.loads((PROJECT_ROOT / "release" / "release_manifest.json").read_text())
  require(manifest["files_published_under_their_own_name_from_a_different_source_file"].get("Makefile") == "release/public_files/Makefile", "the manifest does not publish release/public_files/Makefile as the Makefile")
  require(not any(pattern == "Makefile" for pattern in manifest["include"]), "the manifest still lists the Makefile of the master tree among the included files")
  # the comparison tried on planted damage (each plant must be found, so that a comparison that finds nothing is not mistaken for a clean file)
  plants = {
    "a recipe line of a shared target is changed": (published_text.replace("tools/run_all_gates.py\n", "tools/run_all_gates.py --nothing\n", 1), "the target test differs"),
    "a prerequisite of a shared target is changed": (published_text.replace("test: build-python-environments build-node-modules", "test: build-python-environments", 1), "the target test differs"),
    "a target that the master does not have is added": (published_text + "\nextra-target:\n\t@echo extra\n", "the target extra-target"),
    "a shared target is removed": (published_text.replace("provenance: build-python-environments build-node-modules\n\t$(PY312) tools/write_dependency_provenance.py\n", "", 1), "provenance"),
    "a shared variable is changed": (published_text.replace("VENV_312 := .venv312", "VENV_312 := .venv_other", 1), "the variable VENV_312 differs"),
    "a variable that only the master has is added": (published_text + "\nRELEASE_DIRECTORY := x\n", "the variable RELEASE_DIRECTORY"),
  }
  for description, (planted_text, text_that_a_problem_must_hold) in plants.items():
    require(planted_text != published_text, f"plant '{description}' did not change the text; the plant is out of date")
    problems_found = list_the_problems_of_a_published_makefile_against_the_master_makefile(planted_text, master_text)
    require(any(text_that_a_problem_must_hold in problem for problem in problems_found), f"plant '{description}' was not found: {problems_found}")
  real_problems = list_the_problems_of_a_published_makefile_against_the_master_makefile(published_text, master_text)
  require(real_problems == [], f"the published Makefile and the master Makefile disagree: {real_problems}")
  rules_of_the_published_makefile, _ = read_the_rules_and_the_variables_of_a_makefile(published_text)
  for target_that_the_workflow_and_the_gates_need in ("build", "test", "test-python-3-9", "parameters", "parameters-check", "browser-test", "packages", "demo", "demo-r5", "provenance", "licence-report", "clean", "distclean"):
    require(target_that_the_workflow_and_the_gates_need in rules_of_the_published_makefile, f"the published Makefile lacks the target {target_that_the_workflow_and_the_gates_need}")
  naming_problems = list_the_files_that_name_a_target_that_the_published_makefile_lacks()
  require(naming_problems == [], f"a published file names a target that the published Makefile lacks: {naming_problems}")
  expression = EXPRESSION_THAT_FINDS_A_NAMED_TARGET_OF_THE_MASTER_MAKEFILE_ONLY
  for planted_naming_text, name_that_must_be_found in (("run `make release-dry-run` first", "release-dry-run"), ("run: make PYTHON_FOR_VENV_312=python3.12 release", "release"),
                                                       ("`make contract-status`", "contract-status")):
    found = expression.search(planted_naming_text)
    require(found and found.group(1) == name_that_must_be_found, f"the expression that finds a named master-only target missed its plant {planted_naming_text!r}")
  require(not expression.search("see the release notes: make release-notes-for-the-reader"), "the expression matched a target name that merely begins like a master-only one")
  return {"targets_of_the_published_makefile": len(rules_of_the_published_makefile), "planted_damage_cases_found": len(plants)}


def main():
  print("=== Phase 0 RELEASE COPY test ===")
  with tempfile.TemporaryDirectory() as temporary_name:
    temporary_root = Path(temporary_name)
    source_root = temporary_root / "source"
    destination = temporary_root / "destination"
    ledger_path = temporary_root / "ledger.json"
    source_root.mkdir()
    destination.mkdir()
    manifest_path = make_source_tree(source_root)
    make_destination(destination)

    print("[1/15] dry run writes nothing ...")
    before = snapshot_directory(destination)
    exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path, ["--dry-run"])
    print("      " + output.strip().replace("\n", "\n      "))
    require(exit_code == 0 and "DRY RUN: nothing was written" in output, "dry run should exit 0 and say so")
    require(output.count("ADD ") == 4, f"expected 4 planned additions, saw {output.count('ADD ')}")
    require(snapshot_directory(destination) == before and not ledger_path.exists(), "dry run changed the destination or wrote a ledger")
    print("      PASS")

    print("[2/15] real release ...")
    git_before = {key: value for key, value in snapshot_directory(destination).items() if key.startswith(".git/")}
    readme_before = (destination / "README.md").read_bytes(), os.stat(destination / "README.md").st_mode
    exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path)
    print("      " + output.strip().replace("\n", "\n      "))
    require(exit_code == 0, "real release should exit 0")
    for relative in ["a_module.py", "docs/guide.md", "spec/constants.json", "tools/helper.py"]:
      require((destination / relative).read_bytes() == (source_root / relative).read_bytes(), f"{relative} is not byte-identical")
    require(os.access(destination / "tools" / "helper.py", os.X_OK), "the executable bit of helper.py was lost")
    for relative in ["STATUS.md", "build/ignored.txt", "node_modules/pkg/ignored.js", ".venv39/bin/python", "docs/__pycache__/x.pyc", "docs/big.zkey"]:
      require(not (destination / relative).exists(), f"{relative} should not have been copied")
    require(((destination / "README.md").read_bytes(), os.stat(destination / "README.md").st_mode) == readme_before, "the human's README.md changed")
    require((destination / "notes_from_the_human.txt").read_text() == "keep me\n", "the human's other file changed")
    require({key: value for key, value in snapshot_directory(destination).items() if key.startswith(".git/")} == git_before, ".git changed")
    require(ledger_path.exists(), "no ledger was written")
    print("      PASS")

    print("[3/15] a second release changes nothing ...")
    snapshot_before_second = snapshot_directory(destination)
    exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path)
    print("      " + output.strip().splitlines()[0])
    lines_before_the_plan_summary = output.split("PLAN:")[0].strip()
    require(exit_code == 0 and "SAME=4" in output and lines_before_the_plan_summary == "", "second release should report SAME=4 and no per-file action lines")
    require(snapshot_directory(destination) == snapshot_before_second, "the second release rewrote files")
    print("      PASS")

    print("[4/15] update and removal ...")
    (source_root / "a_module.py").write_text("print('a changed')\n")
    (source_root / "docs" / "guide.md").unlink()
    exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path)
    print("      " + output.strip().replace("\n", "\n      "))
    require(exit_code == 0 and "UPDATE" in output and "REMOVE" in output, "expected an UPDATE and a REMOVE")
    require((destination / "a_module.py").read_text() == "print('a changed')\n", "the update did not arrive")
    require(not (destination / "docs" / "guide.md").exists() and not (destination / "docs").exists(), "the stale file or its empty directory was not removed")
    print("      PASS")

    print("[5/15] a human edit plus a source change is a conflict and nothing at all is written ...")
    (destination / "a_module.py").write_text("print('the human edited this')\n")
    (source_root / "a_module.py").write_text("print('a changed again')\n")
    write_file(source_root / "docs" / "new_file.md", "new\n")
    snapshot_before_conflict = snapshot_directory(destination)
    exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path)
    print("      " + output.strip().replace("\n", "\n      "))
    require(exit_code == 3 and "edited in the destination since the last release" in output, "expected exit 3 and the reason")
    require(snapshot_directory(destination) == snapshot_before_conflict, "a conflicting release still wrote something")
    print("      PASS")

    print("[6/15] a foreign file with different content is a conflict ...")
    (source_root / "a_module.py").write_text("print('a changed')\n")
    (destination / "a_module.py").write_text("print('a changed')\n")  # restore the owned state so that only the foreign file conflicts
    write_file(destination / "docs" / "new_file.md", "somebody else wrote this\n")
    snapshot_before_foreign = snapshot_directory(destination)
    exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path)
    print("      " + output.strip().replace("\n", "\n      "))
    require(exit_code == 3 and "was not put there by this tool" in output, "expected exit 3 for a foreign file")
    require(snapshot_directory(destination) == snapshot_before_foreign, "a conflicting release still wrote something")
    (destination / "docs" / "new_file.md").unlink()
    (destination / "docs").rmdir()
    exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path)
    require(exit_code == 0, f"after removing the foreign file the release should succeed: {output}")
    print("      PASS")

    print("[7/15] a stale file edited by the human is kept ...")
    (destination / "docs" / "new_file.md").write_text("edited by the human after release\n")
    (source_root / "docs" / "new_file.md").unlink()
    exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path)
    print("      " + output.strip().replace("\n", "\n      "))
    require(exit_code == 0 and "KEEP-EDITED" in output, "expected KEEP-EDITED")
    require((destination / "docs" / "new_file.md").read_text() == "edited by the human after release\n", "the human's edited file was deleted or changed")
    print("      PASS")

  print("[8/15] secrets are refused and never printed ...")
  for rule_label, planted_text in (("github token", PLANTED_FAKE_GITHUB_TOKEN), ("private key block", PLANTED_FAKE_PRIVATE_KEY_LINE),
                                   ("aws access key id", PLANTED_FAKE_AWS_KEY_ID)):
    with tempfile.TemporaryDirectory() as temporary_name:
      temporary_root = Path(temporary_name)
      source_root = temporary_root / "source"
      destination = temporary_root / "destination"
      source_root.mkdir()
      destination.mkdir()
      manifest_path = make_source_tree(source_root)
      make_destination(destination)
      write_file(source_root / "docs" / "notes.md", f"some text\n{planted_text}\nmore text\n")
      before = snapshot_directory(destination)
      exit_code, output = run_tool(source_root, destination, manifest_path, temporary_root / "ledger.json")
      print(f"      {rule_label}: exit {exit_code}; report: {output.strip().splitlines()[0]}")
      require(exit_code == 4, f"{rule_label}: expected exit 4")
      require(planted_text not in output and "A1b2C3d4" not in output and "ABCDEFGHIJKLMNOP" not in output, f"{rule_label}: the report leaked the planted text")
      require(snapshot_directory(destination) == before and not (temporary_root / "ledger.json").exists(), f"{rule_label}: something was written")
  print("      PASS")

  print("[9/15] unsafe selections are refused ...")
  with tempfile.TemporaryDirectory() as temporary_name:
    temporary_root = Path(temporary_name)
    source_root = temporary_root / "source"
    destination = temporary_root / "destination"
    source_root.mkdir()
    destination.mkdir()
    manifest_path = make_source_tree(source_root)
    make_destination(destination)
    ledger_path = temporary_root / "ledger.json"
    os.symlink("/etc/hostname", source_root / "docs" / "linked_file")
    exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path)
    print(f"      symbolic link: exit {exit_code}: {output.strip().splitlines()[0]}")
    require(exit_code == 2 and "symbolic link" in output, "a symbolic link should be refused with exit 2")
    (source_root / "docs" / "linked_file").unlink()
    write_file(source_root / ".git" / "config", "x\n")
    manifest_with_git = dict(MANIFEST_FOR_TEMPORARY_TREES, include=MANIFEST_FOR_TEMPORARY_TREES["include"] + [".git/**"])
    (source_root / "manifest_with_git.json").write_text(json.dumps(manifest_with_git))
    # .git directories are pruned from the walk, so the selection cannot contain them; a manifest that names one must still end clean (nothing selected inside .git).
    exit_code, output = run_tool(source_root, destination, source_root / "manifest_with_git.json", ledger_path, ["--dry-run"])
    print(f"      manifest naming .git/**: exit {exit_code}: {output.strip().splitlines()[-1]}")
    require(".git/config" not in output, "a .git path appeared in the plan")
    exit_code, output = run_tool(source_root, temporary_root / "does_not_exist", manifest_path, ledger_path)
    print(f"      missing destination: exit {exit_code}: {output.strip().splitlines()[0][:100]}")
    require(exit_code == 2 and "never creates it" in output, "a missing destination should be refused with exit 2")
    inside = source_root / "inside_the_source"
    inside.mkdir()
    exit_code, output = run_tool(source_root, inside, manifest_path, ledger_path)
    print(f"      destination inside the source: exit {exit_code}: {output.strip().splitlines()[0][:100]}")
    require(exit_code == 2 and "separate directories" in output, "a destination inside the source should be refused with exit 2")
    print("      PASS")

  print("[10/15] README.md is never written ...")
  with tempfile.TemporaryDirectory() as temporary_name:
    temporary_root = Path(temporary_name)
    source_root = temporary_root / "source"
    destination = temporary_root / "destination"
    source_root.mkdir()
    destination.mkdir()
    manifest_path = make_source_tree(source_root)
    make_destination(destination)
    write_file(source_root / "README.md", "THE TOOL MUST NOT WRITE THIS\n")
    exit_code, output = run_tool(source_root, destination, manifest_path, temporary_root / "ledger.json")
    print("      " + [line for line in output.splitlines() if "README" in line][0])
    require(exit_code == 0 and (destination / "README.md").read_text() == "HUMAN README -- never overwritten\n", "README.md was written")
    print("      PASS")

  print("[11/15] the tool imports no subprocess module and contains no network or push code ...")
  tool_source = TOOL_PATH.read_text()
  for forbidden in ("import subprocess", "from subprocess", "os.system", "socket", "urllib", "requests", "git push", "http.client"):
    require(forbidden not in tool_source, f"the tool source contains {forbidden!r}")
  print("      PASS")

  print("[12/15] the real manifest on the real tree (dry run into an empty temporary destination) ...")
  with tempfile.TemporaryDirectory() as temporary_name:
    temporary_root = Path(temporary_name)
    destination = temporary_root / "destination"
    destination.mkdir()
    exit_code, output = run_tool(PROJECT_ROOT, destination, PROJECT_ROOT / "release" / "release_manifest.json", temporary_root / "ledger.json", ["--dry-run"])
    planned = [line.split()[1] for line in output.splitlines() if line.startswith("ADD ")]
    print(f"      exit {exit_code}; {len(planned)} files planned; last line: {output.strip().splitlines()[-1]}")
    require(exit_code == 0, f"the real dry run failed: {output[-500:]}")
    for required_prefix in ("spec/", "circuits/", "python/", "tools/", "gates/"):
      require(any(path.startswith(required_prefix) for path in planned), f"nothing selected from {required_prefix}")
    forbidden_pattern = re.compile(r"^(STATUS|JOURNAL|DECISIONS|ENVIRONMENT|PHASE_GATES|Request_Decisions_from_Chris)\.md$|^(release|evidence|build|node_modules)/|\.venv")
    leaked = [path for path in planned if forbidden_pattern.search(path)]
    require(leaked == [], f"internal files selected for release: {leaked}")
    require(not (temporary_root / "ledger.json").exists(), "a dry run wrote a ledger")
    selected_count = len(planned)

  print("[13/15] DECISIONS F46: a parameter file that differs from its record is refused (exit 5) and nothing is written ...")
  outcomes_of_the_parameter_record_cases = run_the_cases_of_check_13_parameter_files_against_their_records()
  print("      PASS")

  print("[14/15] DECISIONS F74: the manifest publishes another file of the tree under a path (the Makefile), refuses what is unsafe, and never publishes the file of that name ...")
  outcomes_of_the_substitution_cases = run_the_cases_of_check_14_substituted_source_files()
  print("      PASS")

  print("[15/15] DECISIONS F74: the published Makefile equals the master Makefile in every shared target and variable, holds no forbidden string, and no published file names a master-only target ...")
  summary_of_the_published_makefile = run_the_cases_of_check_15_the_published_makefile_of_the_real_tree()
  print(f"      {summary_of_the_published_makefile}")
  print("      PASS")

  toolchain.write_evidence_json("phase_h0_6_release_copy", {"real_manifest_files_selected": selected_count, "parameter_record_cases_exit_codes": outcomes_of_the_parameter_record_cases,
                                                                              "substitution_cases_exit_codes": outcomes_of_the_substitution_cases, "published_makefile": summary_of_the_published_makefile})
  print()
  print("=== ALL PHASE 0 RELEASE COPY CHECKS PASS ===")


if __name__ == "__main__":
  main()
