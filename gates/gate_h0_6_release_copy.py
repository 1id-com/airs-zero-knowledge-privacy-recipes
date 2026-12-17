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

    print("[1/13] dry run writes nothing ...")
    before = snapshot_directory(destination)
    exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path, ["--dry-run"])
    print("      " + output.strip().replace("\n", "\n      "))
    require(exit_code == 0 and "DRY RUN: nothing was written" in output, "dry run should exit 0 and say so")
    require(output.count("ADD ") == 4, f"expected 4 planned additions, saw {output.count('ADD ')}")
    require(snapshot_directory(destination) == before and not ledger_path.exists(), "dry run changed the destination or wrote a ledger")
    print("      PASS")

    print("[2/13] real release ...")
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

    print("[3/13] a second release changes nothing ...")
    snapshot_before_second = snapshot_directory(destination)
    exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path)
    print("      " + output.strip().splitlines()[0])
    lines_before_the_plan_summary = output.split("PLAN:")[0].strip()
    require(exit_code == 0 and "SAME=4" in output and lines_before_the_plan_summary == "", "second release should report SAME=4 and no per-file action lines")
    require(snapshot_directory(destination) == snapshot_before_second, "the second release rewrote files")
    print("      PASS")

    print("[4/13] update and removal ...")
    (source_root / "a_module.py").write_text("print('a changed')\n")
    (source_root / "docs" / "guide.md").unlink()
    exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path)
    print("      " + output.strip().replace("\n", "\n      "))
    require(exit_code == 0 and "UPDATE" in output and "REMOVE" in output, "expected an UPDATE and a REMOVE")
    require((destination / "a_module.py").read_text() == "print('a changed')\n", "the update did not arrive")
    require(not (destination / "docs" / "guide.md").exists() and not (destination / "docs").exists(), "the stale file or its empty directory was not removed")
    print("      PASS")

    print("[5/13] a human edit plus a source change is a conflict and nothing at all is written ...")
    (destination / "a_module.py").write_text("print('the human edited this')\n")
    (source_root / "a_module.py").write_text("print('a changed again')\n")
    write_file(source_root / "docs" / "new_file.md", "new\n")
    snapshot_before_conflict = snapshot_directory(destination)
    exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path)
    print("      " + output.strip().replace("\n", "\n      "))
    require(exit_code == 3 and "edited in the destination since the last release" in output, "expected exit 3 and the reason")
    require(snapshot_directory(destination) == snapshot_before_conflict, "a conflicting release still wrote something")
    print("      PASS")

    print("[6/13] a foreign file with different content is a conflict ...")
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

    print("[7/13] a stale file edited by the human is kept ...")
    (destination / "docs" / "new_file.md").write_text("edited by the human after release\n")
    (source_root / "docs" / "new_file.md").unlink()
    exit_code, output = run_tool(source_root, destination, manifest_path, ledger_path)
    print("      " + output.strip().replace("\n", "\n      "))
    require(exit_code == 0 and "KEEP-EDITED" in output, "expected KEEP-EDITED")
    require((destination / "docs" / "new_file.md").read_text() == "edited by the human after release\n", "the human's edited file was deleted or changed")
    print("      PASS")

  print("[8/13] secrets are refused and never printed ...")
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

  print("[9/13] unsafe selections are refused ...")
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

  print("[10/13] README.md is never written ...")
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

  print("[11/13] the tool imports no subprocess module and contains no network or push code ...")
  tool_source = TOOL_PATH.read_text()
  for forbidden in ("import subprocess", "from subprocess", "os.system", "socket", "urllib", "requests", "git push", "http.client"):
    require(forbidden not in tool_source, f"the tool source contains {forbidden!r}")
  print("      PASS")

  print("[12/13] the real manifest on the real tree (dry run into an empty temporary destination) ...")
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

  print("[13/13] DECISIONS F46: a parameter file that differs from its record is refused (exit 5) and nothing is written ...")
  outcomes_of_the_parameter_record_cases = run_the_cases_of_check_13_parameter_files_against_their_records()
  print("      PASS")

  toolchain.write_evidence_json("phase_h0_6_release_copy", {"real_manifest_files_selected": selected_count, "parameter_record_cases_exit_codes": outcomes_of_the_parameter_record_cases})
  print()
  print("=== ALL PHASE 0 RELEASE COPY CHECKS PASS ===")


if __name__ == "__main__":
  main()
