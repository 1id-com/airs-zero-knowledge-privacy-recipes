"""Makes the FROZEN RECORD of gate C8.8: a vault secret SEALED by the library's backend to the KEY OF THE 1ID IDENTITY of ANOTHER machine (the Windows laptop `rog`: the TPM attestation key that signs for its
`urn:aid:...`), through the helper program of the 1id software, and opened again in a LATER, SEPARATE process, as the human asked in the answer to Q5 (DECISIONS F-Q5, F58 and F63).

A MAKER RUN BY HAND, NEVER BY A GATE (the key must be used by a person or an agent who has the machine). Gate C8.8 reads the frozen record and checks everything that can be checked again offline
(tools/phase8_sealing_gate_helpers.py `check_a_sealing_record_or_raise`): it opens the sealed file again with its own derivation from the recorded signature, verifies that signature with textbook RSA under the
key in the leaf of the identity's certificate chain, and has the library of both languages open the real sealed file.

THE SESSION, in the order of the steps (`the key machine` holds the key and the 1id software; `the library machine` is this one):
  1. library machine: `bundle` writes <session directory>/bundle.zip (the 16 files of the library that the backend needs, the 4 specification files that they read, and the driver of the key machine) and
                      bundle.base64.txt (the same as text, for a tool that moves text and not files).
  2. key machine    : the bundle is unpacked into a new directory and the driver (tools/seal_a_test_secret_to_the_one_id_identity_key_and_open_it_again_on_the_key_machine.py, whose text is in the bundle) is run twice,
                      each time as a NEW process: `seal` (the backend seals a new vault secret: the helper and so the TPM sign twice; two more signatures are asked directly and recorded) and, afterwards, `open`
                      (the backend opens the sealed file: one more signature; one more recorded). Each run prints ONE JSON report; save them as <session directory>/step_one_report.json and step_two_report.json.
  3. library machine: `finish` puts the two reports together into the record, checks the record with the gate's own checker and writes it to evidence/level_b_identity_signer_records/.
`dry-run` does steps 1 to 3 on THIS machine with a software key and the test double of the helper (the bundle is unpacked into an empty directory, as it is on the key machine), to prove that the pipeline works
before the real key is used; its record is written to <session directory>/dry_run_record.json and is NEVER evidence.

The record holds PUBLIC facts (the identity URN and its certificate chain, the helper's file hash, the machine description), the sealed file, the signatures over the sealing message (key material of a
throwaway test value: the record says so, and the gate's checker refuses a record that holds the value or the key itself) and a digest of the test value.

  .venv312/bin/python tools/make_the_frozen_record_of_a_vault_sealed_to_the_1id_identity_key_of_another_machine.py bundle [--session-directory build/vault_sealing_session]
  .venv312/bin/python tools/make_the_frozen_record_of_a_vault_sealed_to_the_1id_identity_key_of_another_machine.py dry-run [--session-directory ...]
  .venv312/bin/python tools/make_the_frozen_record_of_a_vault_sealed_to_the_1id_identity_key_of_another_machine.py finish --pinned-helper-sha256-hexadecimal HEX [--machine-alias rog] [--session-directory ...] [--output-file ...]
"""
from __future__ import annotations

import argparse
import ast
import base64
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Set

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import phase8_sealing_gate_helpers as helpers  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

PACKAGE_NAME = "airs_zero_knowledge_privacy_recipes"
DEFAULT_SESSION_DIRECTORY = PROJECT_ROOT / "build" / "vault_sealing_session"
DEFAULT_OUTPUT_FILE = PROJECT_ROOT / "evidence" / "level_b_identity_signer_records" / "tpm_identity_key_vault_sealing_of_the_rog_laptop.json"
PATH_OF_THE_LEVEL_B_RECORD = PROJECT_ROOT / "evidence" / "level_b_identity_signer_records" / "tpm_identity_key_of_the_rog_laptop.json"
NAME_OF_THE_DRIVER_IN_THE_TREE = "tools/seal_a_test_secret_to_the_one_id_identity_key_and_open_it_again_on_the_key_machine.py"
DOTTED_NAME_OF_THE_BACKEND = f"{PACKAGE_NAME}.agent.one_id_identity_signature_sealing_backend"
NAMES_OF_THE_SPECIFICATION_FILES_THAT_THE_BACKEND_READS = (
  "bn254_scalar_field_and_baby_jubjub_constants.json", "hash_domain_separation_labels.json", "poseidon_bn254_parameters.json", "protocol_conventions.json")
LIST_NAME_OF_THE_RECORD = "c8-8-record-list"
TEXT_OF_THE_TEST_DATA_WARNING = (
  "TEST DATA: the value that was sealed is a throwaway test value that the run drew itself, not a secret of any agent, and the signatures in this record are the key material of that test value; they are kept here "
  "on purpose. The identity, its certificate chain and the machine are real: they are public facts of the human's own laptop, so do not publish this record without the human's decision (DECISIONS F63).")


def say(text: str) -> None:
  print(text, flush=True)


def read_a_json_file(path: Path) -> Any:
  return json.loads(path.read_text(encoding="utf-8"))


def compute_the_sha256_hexadecimal_of_a_file(path: Path) -> str:
  return hashlib.sha256(path.read_bytes()).hexdigest()


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ the bundle

def find_the_file_of_a_library_module(dotted_name: str) -> Path | None:
  base = PROJECT_ROOT / "python" / Path(*dotted_name.split("."))
  if (base / "__init__.py").is_file():
    return base / "__init__.py"
  if base.with_suffix(".py").is_file():
    return base.with_suffix(".py")
  return None


def find_the_library_modules_that_a_module_needs(dotted_name_of_the_start: str) -> List[str]:
  """The closure of the library's own modules that a module imports (an AST scan of the relative and absolute imports; the parent packages are imported first, so their __init__ files count)."""
  needed: Dict[str, Path] = {}
  queue = [dotted_name_of_the_start]
  while queue:
    dotted_name = queue.pop()
    if dotted_name in needed:
      continue
    file_path = find_the_file_of_a_library_module(dotted_name)
    if file_path is None:
      continue
    needed[dotted_name] = file_path
    parts = dotted_name.split(".")
    for index in range(1, len(parts)):
      queue.append(".".join(parts[:index]))
    is_package = file_path.name == "__init__.py"
    package_parts = parts if is_package else parts[:-1]
    for node in ast.walk(ast.parse(file_path.read_text(encoding="utf-8"))):
      if isinstance(node, ast.ImportFrom):
        if node.level > 0:
          base_parts = package_parts[: len(package_parts) - (node.level - 1)]
          target = ".".join(base_parts + (node.module.split(".") if node.module else []))
        elif node.module and node.module.split(".")[0] == PACKAGE_NAME:
          target = node.module
        else:
          continue
        queue.append(target)
        for alias in node.names:
          queue.append(f"{target}.{alias.name}")
      elif isinstance(node, ast.Import):
        queue.extend(alias.name for alias in node.names if alias.name.split(".")[0] == PACKAGE_NAME)
  return sorted(needed)


def list_the_files_of_the_bundle() -> Dict[str, Path]:
  """The path inside the bundle (the path that the file has in the tree) -> the file of this tree."""
  files: Dict[str, Path] = {}
  for dotted_name in find_the_library_modules_that_a_module_needs(DOTTED_NAME_OF_THE_BACKEND):
    file_path = find_the_file_of_a_library_module(dotted_name)
    assert file_path is not None
    files[file_path.relative_to(PROJECT_ROOT).as_posix()] = file_path
  for specification_file_name in NAMES_OF_THE_SPECIFICATION_FILES_THAT_THE_BACKEND_READS:
    specification_path = PROJECT_ROOT / "spec" / specification_file_name
    if not specification_path.is_file():
      raise SystemExit(f"the specification file {specification_file_name} is missing")
    files[f"spec/{specification_file_name}"] = specification_path
  files[NAME_OF_THE_DRIVER_IN_THE_TREE] = PROJECT_ROOT / NAME_OF_THE_DRIVER_IN_THE_TREE
  return files


def run_the_bundle_step(session_directory: Path) -> Dict[str, Any]:
  session_directory.mkdir(parents=True, exist_ok=True)
  files = list_the_files_of_the_bundle()
  zip_path = session_directory / "bundle.zip"
  with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
    for path_in_the_bundle in sorted(files):
      information = zipfile.ZipInfo(path_in_the_bundle, date_time=(1980, 1, 1, 0, 0, 0))  # a fixed time, so that the same tree gives the same bundle
      information.compress_type = zipfile.ZIP_DEFLATED
      information.external_attr = 0o644 << 16
      archive.writestr(information, files[path_in_the_bundle].read_bytes())
  (session_directory / "bundle.base64.txt").write_text(base64.b64encode(zip_path.read_bytes()).decode("ascii"), encoding="ascii")
  manifest = {"sha256_hexadecimal_of_the_zip": compute_the_sha256_hexadecimal_of_a_file(zip_path), "bytes_of_the_zip": zip_path.stat().st_size,
              "sha256_hexadecimal_of_each_file_by_path": {name: compute_the_sha256_hexadecimal_of_a_file(path) for name, path in sorted(files.items())}}
  (session_directory / "bundle_manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")
  say(f"bundle: {len(files)} files, {manifest['bytes_of_the_zip']} bytes, sha256 {manifest['sha256_hexadecimal_of_the_zip']} -> {zip_path}")
  return manifest


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- the record

def read_the_leaf_certificate_of_the_identity_chain(chain_text: str) -> x509.Certificate:
  certificates = x509.load_pem_x509_certificates(chain_text.encode("ascii"))
  if not certificates:
    raise SystemExit("the identity chain holds no certificate")
  return certificates[0]


def make_the_utc_time_text_of_now() -> str:
  # with microseconds, like the times of the steps: a record made within the second in which its second step ended must not look as if it were made before that step ended
  return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def make_the_record_from_the_two_reports(step_one_report: Dict[str, Any], step_two_report: Dict[str, Any], pinned_helper_sha256_hexadecimal: str, machine_alias: str, this_is_a_dry_run: bool) -> Dict[str, Any]:
  for report_name, report in (("step one", step_one_report), ("step two", step_two_report)):
    if "error" in report:
      raise SystemExit(f"{report_name} reported an error: {report['error']}")
  if step_one_report["step"] != "seal" or step_two_report["step"] != "open":
    raise SystemExit("the reports must be those of the sealing step and the opening step, in that order")
  for member_name in ("identity_facts", "helper_sha256_hexadecimal", "machine", "files_that_ran", "list_name", "helper_file_name", "helper_version_report"):
    if step_one_report[member_name] != step_two_report[member_name]:
      raise SystemExit(f"the two steps disagree about {member_name}")
  facts = step_one_report["identity_facts"]
  name_of_the_chain = "identity_certificate_chain"
  leaf_certificate = read_the_leaf_certificate_of_the_identity_chain(facts["certificate_chain_pem_texts_by_name"][name_of_the_chain])
  common_name = leaf_certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
  helper_version_report = dict(step_one_report["helper_version_report"])
  if "binary" not in helper_version_report:
    if not this_is_a_dry_run:
      raise SystemExit("the helper's version report has no `binary` member: the record needs the report of a real helper")
    helper_version_report["binary"] = "oneid-enroll"  # the test double does not say it; the dry run is never evidence
  record: Dict[str, Any] = {
    "record_format": helpers.NAME_OF_THE_RECORD_FORMAT, "test_data_warning": TEXT_OF_THE_TEST_DATA_WARNING, "what_the_record_does_and_does_not_show": list(helpers.SENTENCES_THAT_THE_RECORD_MUST_SAY),
    "made_at_utc": make_the_utc_time_text_of_now(),
    "identity": {
      "agent_identity_urn": facts["agent_identity_urn"], "certificate_chain_pem_texts_by_name": {name_of_the_chain: facts["certificate_chain_pem_texts_by_name"][name_of_the_chain]},
      "enrolled_at": facts["enrolled_at"], "hsm_key_reference": facts["hsm_key_reference"], "key_algorithm": facts["key_algorithm"], "leaf_certificate_subject_common_name": common_name,
      "local_signing_device_type": facts["local_signing_device_type"], "name_of_the_certificate_chain_whose_leaf_is_the_key": name_of_the_chain,
      "sha256_hexadecimal_of_the_leaf_certificate_in_der_form": hashlib.sha256(leaf_certificate.public_bytes(serialization.Encoding.DER)).hexdigest(), "trust_tier": facts["trust_tier"]},
    "key_machine": {
      "helper_version_report": {"binary": helper_version_report["binary"], "sha256_hexadecimal_of_the_helper_file": step_one_report["helper_sha256_hexadecimal"], "version": helper_version_report["version"]},
      "machine": step_one_report["machine"], "machine_alias": machine_alias, "python_version_of_the_key_machine": step_one_report["machine"]["python_version"]},
    "pinned_helper_sha256_hexadecimal": pinned_helper_sha256_hexadecimal, "list_name": step_one_report["list_name"], "sealed_file_text": step_one_report["sealed_file_text"],
    "code_that_ran": {"sha256_hexadecimal_of_each_file_by_path": step_one_report["files_that_ran"]},
    "step_one_sealing": {name: step_one_report[name] for name in ("digest_of_the_test_value", "process_finished_at_utc", "process_identifier", "process_started_at_utc", "seconds_for_the_whole_step", "seconds_per_signature", "signatures_base64")},
    "step_two_opening": {name: step_two_report[name] for name in ("digest_of_the_test_value", "process_finished_at_utc", "process_identifier", "process_started_at_utc", "seconds_for_the_whole_step", "seconds_per_signature", "signatures_base64")}}
  if step_two_report["sealed_file_text"] != step_one_report["sealed_file_text"]:
    raise SystemExit("the sealed file changed between the two steps")
  return record


def run_the_finish_step(step_one_report_path: Path, step_two_report_path: Path, output_file: Path, pinned_helper_sha256_hexadecimal: str, machine_alias: str, this_is_a_dry_run: bool, overwrite: bool) -> None:
  if output_file.exists() and not overwrite:
    raise SystemExit(f"{output_file} exists already: pass --overwrite to replace it")
  record = make_the_record_from_the_two_reports(read_a_json_file(step_one_report_path), read_a_json_file(step_two_report_path), pinned_helper_sha256_hexadecimal.lower(), machine_alias, this_is_a_dry_run)
  record_text = json.dumps(record, indent=1, sort_keys=True) + "\n"
  level_b_text = PATH_OF_THE_LEVEL_B_RECORD.read_text(encoding="utf-8") if (PATH_OF_THE_LEVEL_B_RECORD.is_file() and not this_is_a_dry_run) else None
  facts = helpers.check_a_sealing_record_or_raise(record_text, PROJECT_ROOT, "tpm", level_b_text)
  output_file.parent.mkdir(parents=True, exist_ok=True)
  output_file.write_text(record_text, encoding="utf-8")
  say(f"record written: {output_file} ({len(record_text)} characters); checked by the gate's own checker: {json.dumps(facts)[:400]}")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- the dry run

def run_the_dry_run(session_directory: Path) -> None:
  """Steps 1 to 3 on this machine: a software RSA identity that is described as a TPM identity, the test double of the helper in the place where the SDK installs the helper, the bundle unpacked into an empty
  directory, the driver run twice as two new processes. Proves the bundle is complete and the driver, the maker and the checker agree; proves nothing about a TPM."""
  say("dry run: software identity, test double of the helper (this is NEVER evidence)")
  manifest = run_the_bundle_step(session_directory)
  work_directory = Path(tempfile.mkdtemp(prefix="airs_c8_8_dry_run_"))
  try:
    with zipfile.ZipFile(session_directory / "bundle.zip") as archive:
      archive.extractall(work_directory / "package")
    identity_private_key = helpers.make_a_test_rsa_2048_private_key()
    authority_private_key = helpers.make_a_test_rsa_2048_private_key()
    chain_text = helpers.make_a_certificate_chain_text_with_a_leaf_for_a_public_key(identity_private_key.public_key(), authority_private_key)
    config_home = work_directory / "config"
    credentials_directory = helpers.save_a_credentials_file_with_the_one_id_sdk(
      config_home, identity_certificate_chain_pem=chain_text, trust_tier="sovereign", key_algorithm="tpm-ak", hsm_key_reference="transient", private_key_pem=None)
    wrapper_path, _arguments_log = helpers.make_a_wrapper_of_the_test_double_of_the_helper("sign_with_the_private_key", credentials_directory / "bin", helpers.write_a_private_key_as_pkcs8_pem_text(identity_private_key))
    pinned_hash = compute_the_sha256_hexadecimal_of_a_file(wrapper_path)
    environment = dict(os.environ)
    environment["XDG_CONFIG_HOME"] = str(config_home)
    environment.pop("APPDATA", None)
    reports: List[Dict[str, Any]] = []
    for step in ("seal", "open"):
      completed = subprocess.run(
        [sys.executable, "-B", str(work_directory / "package" / NAME_OF_THE_DRIVER_IN_THE_TREE), step, "--package-directory", str(work_directory / "package"), "--work-directory", str(work_directory / "work"),
         "--list-name", LIST_NAME_OF_THE_RECORD, "--pinned-helper-sha256-hexadecimal", pinned_hash], capture_output=True, text=True, env=environment, cwd=str(work_directory), timeout=600)
      if completed.returncode != 0:
        raise SystemExit(f"the driver failed in the {step} step: {completed.stdout[:500]} {completed.stderr[:1500]}")
      reports.append(json.loads(completed.stdout))
      (session_directory / f"dry_run_step_{'one' if step == 'seal' else 'two'}_report.json").write_text(completed.stdout, encoding="utf-8")
      say(f"dry run: step {step} done in process {reports[-1]['process_identifier']}, {reports[-1]['seconds_for_the_whole_step']} s")
    if reports[0]["files_that_ran"] != {name: digest for name, digest in manifest["sha256_hexadecimal_of_each_file_by_path"].items()}:
      raise SystemExit("the files that ran are not the files of the bundle")
    run_the_finish_step(session_directory / "dry_run_step_one_report.json", session_directory / "dry_run_step_two_report.json", session_directory / "dry_run_record.json", pinned_hash,
                        "dry-run-on-this-machine-with-a-test-double", this_is_a_dry_run=True, overwrite=True)
  finally:
    shutil.rmtree(work_directory, ignore_errors=True)


def main() -> int:
  parser = argparse.ArgumentParser()
  parser.add_argument("step", choices=["bundle", "dry-run", "finish"])
  parser.add_argument("--session-directory", default=str(DEFAULT_SESSION_DIRECTORY))
  parser.add_argument("--output-file", default=str(DEFAULT_OUTPUT_FILE))
  parser.add_argument("--pinned-helper-sha256-hexadecimal")
  parser.add_argument("--machine-alias", default="rog")
  parser.add_argument("--overwrite", action="store_true")
  arguments = parser.parse_args()
  session_directory = Path(arguments.session_directory)
  if arguments.step == "bundle":
    run_the_bundle_step(session_directory)
  elif arguments.step == "dry-run":
    run_the_dry_run(session_directory)
  else:
    if not arguments.pinned_helper_sha256_hexadecimal:
      raise SystemExit("finish needs --pinned-helper-sha256-hexadecimal (the hash that the key machine's run pinned)")
    run_the_finish_step(session_directory / "step_one_report.json", session_directory / "step_two_report.json", Path(arguments.output_file), arguments.pinned_helper_sha256_hexadecimal, arguments.machine_alias,
                        this_is_a_dry_run=False, overwrite=arguments.overwrite)
  return 0


if __name__ == "__main__":
  sys.exit(main())
