"""Phase 7 gate C7.1 R9 HIDDEN QUALIFICATION WITH REAL ANONCREDS (library `anoncreds` 0.2.3, Apache-2.0): an insurer issues a credential (coverage_amount, valid_until, license_number, with a revocation
registry) to a wallet; the relying party asks for `coverage_amount >= threshold`, `valid_until >= today` (a number YYYYMMDD) and non-revocation, restricted to the credential definitions it trusts, with a
nonce derived from its fresh challenge AND the R1 nickname of the agent; the agent answers with an AnonCreds presentation and a REAL R1 (or R2) presentation of this repository whose challenge covers the
digests of the request answered and of the credential presentation.

RUN PRECONDITIONS: project virtualenv python with `cryptography` and the distribution `anoncreds` 0.2.3; `npm ci` done and the R1/R2 parameters built (`make parameters`; the real proofs are made and
verified by the library). No network. About 15 real R1/R2 proofs of about 3 s each and as many verifications of about 1.5 s.

What this file writes itself (never taken from the library it tests): the composition challenge (`oracle_composition_challenge_wire_text` of tools/phase7_gate_helpers.py, from its documented definition);
the nonce (SHA-256 of a label, the challenge, the nickname and the digest of the request body, 10 octets as a decimal number); the expected request (names, predicates, restrictions, interval, read
against the issuer's published status list); today's number from the calendar of the `datetime` package; the 12 written forms of the private values (scanned with the boundary rule of check 6); the
reason codes of every refusal (typed here).

Checks (all GATED):
  1. the linked library is named and sits behind ONE interface: `recipes/r9-hidden-qualification/LINKED_LIBRARIES.json` names the distribution, its version and licence and they equal the installed
     distribution's metadata (version, the licence classifier, the home page); no Python file of the project except the interface imports `anoncreds` (found by parsing every file, not by text search); the
     implementation class has every method of the interface; the linked library's version is the tested one.
  2. THE HONEST CASES: the R1 form is accepted with the nickname that the presentation proves (the same agent gets the same nickname under another challenge), the R2 form with the same credential is
     accepted with no nickname; the request answered is the expected request of this file (names, predicates, restrictions, the interval of the issuer's published status list); the nonce is this file's
     formula; the challenge of the R1 and of the R2 presentation is this file's composition challenge over the digest of the request and the digest of the credential presentation.
  3. THE HONEST WALLET REFUSES TO PROVE WHAT IS NOT TRUE, each with its own reason code: a threshold above the value (`qualification_not_met`; the linked library itself refuses to prove it, and when
     the wallet's own check is made blind the composition turns that refusal into the same code), an expired credential (`credential_expired`), a revoked credential (`credential_revoked`, from the
     status list that lists the index), an issuer outside the trusted set (`issuer_not_trusted`), a status list older than the maximum age (`status_list_too_old`), no credential at all
     (`no_credential_in_the_wallet`); nothing is proved and no secret is printed.
  4. THE CHEATING WALLET (a wallet that skips its own checks and builds the proof with the linked library) IS REFUSED BY THE VERIFIER, each with its own reason code where the verifier can tell:
     a smaller threshold and an older date than asked (`predicate_does_not_match_the_request`; the same proofs are ACCEPTED by the linked library alone: the verdict of the composition is the
     only thing that refuses them), another attribute or another predicate type under the same name (the same reason), a credential of an issuer outside the trusted set under the verifier's own request
     text (`issuer_not_trusted`; the library alone refuses with an error), the same credential after the presenter REMOVED the restrictions from the request it answered
     (`request_restrictions_changed_by_the_presenter`), a revoked credential with the status list that lists it (the library says False: `credential_proof_invalid`, the verifier cannot tell it from
     another invalid proof), a status list that the verifier holds but that is older than the maximum age (`status_list_too_old`), a proof for a status list other than the verifier's
     (`status_list_used_by_the_presenter_is_not_the_requested_one`), a presentation that claims another nickname than its R1 proof (`nickname_does_not_match_the_claimed_one`), an R1 presentation made for
     ANOTHER credential presentation (`challenge_mismatch`), and a presentation answered for another challenge (`request_nonce_does_not_match_the_challenge_and_nickname`).
  5. THE SHAPE AND THE TIE: 21 changes made by hand to the honest presentation (a key too many, another form, a nickname in the R2 form, texts too long or not texts, a credential presentation that is not JSON,
     one added character, a revealed attribute, a predicate left out, two sub-proofs, a foreign credential definition, no sub-proof (with its predicates still pointing to it, and with none), no timestamp)
     each give their reason code; a presentation shown twice
     with one single-use registry is refused the second time (`challenge_already_used`); the verifier object refuses a challenge it did not issue or has already spent (`fresh_challenge_unknown`),
     a malformed challenge (`fresh_challenge_malformed`).
  6. NOTHING PRIVATE IN THE TEXT: the presentation (the credential proof, the request, the R1 proof) is scanned for 12 written forms of the credential's private values (the amount, the date and the license
     number, four forms each, scanned with a boundary rule so that a number inside a long random number is not a hit) and for the link secret and the agent's secret; none is found; the scanner finds each
     form planted in a copy of the text and does not flag a form inside a longer number.
  7. WHAT IT DOES NOT DO, SHOWN: a lender that lets another agent use its credential and its link secret passes: the borrower (an agent of the same list that holds no credential) makes a presentation with
     the lender's credential and is ACCEPTED, under the borrower's own nickname; and negative controls: the calendar function equals the `datetime` package on 12 dates (leap days, year ends), the nonce and
     the challenge change with each of their inputs, 14 malformed requirements are refused.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_7_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c7_1_r9_hidden_qualification.json
Approximate runtime: about 3 minutes (15 real proofs and their verifications, the AnonCreds operations of a few seconds).
"""
from __future__ import annotations

import ast
import datetime
import hashlib
import importlib.metadata
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase7_anoncreds_gate_helpers as anoncreds_helpers  # noqa: E402
import phase7_gate_helpers as phase7_helpers  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402

NUMBER_OF_CHECKS = 7
R9 = anoncreds_helpers.HIDDEN_QUALIFICATION_RECIPE
ADAPTER = anoncreds_helpers.CREDENTIAL_LIBRARY_MODULE
NOW = anoncreds_helpers.GATE_CLOCK_UNIX_SECONDS
VERIFIER_ORIGIN = anoncreds_helpers.VERIFIER_ORIGIN
NICKNAME_PERIOD = "hidden-qualification"
NAME_OF_THE_LINKED_DISTRIBUTION = "anoncreds"
VERSION_OF_THE_LINKED_DISTRIBUTION = "0.2.3"
SPDX_IDENTIFIER_BY_LICENCE_CLASSIFIER = {"License :: OSI Approved :: Apache Software License": "Apache-2.0"}
LABEL_OF_THE_NONCE_FORMULA = b"airs-zkpr-v1/hidden-qualification-nonce"
MESSAGE_LABEL_OF_A_QUALIFICATION = b"qualification\x00"
LINKED_LIBRARIES_FILE_OF_R9 = PROJECT_ROOT / "recipes" / "r9-hidden-qualification" / "LINKED_LIBRARIES.json"
INTERFACE_FILE_OF_R9 = PROJECT_ROOT / "recipes" / "r9-hidden-qualification" / "python" / "anoncreds_credential_library_behind_our_own_interface.py"
DIRECTORIES_WITH_PYTHON_FILES_OF_THE_PROJECT = ("python", "recipes", "tools", "gates")

_STATE: Dict[str, Any] = {}


def require_that(condition: Any, description_of_what_must_hold: str, details: str = "") -> None:
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold}" + (f": {details}" if details else ""))


def print_check_banner(check_index: int, description: str) -> None:
  print(f"[{check_index}/{NUMBER_OF_CHECKS}] {description} ...")


# ------------------------------------------------------------------------------------------------------------------------------------ the world and the honest presentations

def get_the_world() -> Any:
  if "world" not in _STATE:
    began = time.time()
    _STATE["world"] = anoncreds_helpers.build_the_anoncreds_world_of_the_gate_of_r9()
    print(f"      (the AnonCreds world of the gate was built in {time.time() - began:.1f} s)")
  return _STATE["world"]


def make_a_verifier(world: Any, records: Any = None, requirement: Any = None) -> Any:
  return R9.HiddenQualificationVerifier(requirement=world.requirement if requirement is None else requirement,
                                        issuer_public_records=[world.record_of_the_insurer_before_the_revocation, world.record_of_the_foreign_insurer] if records is None else records,
                                        verifier_origin=VERIFIER_ORIGIN, trusted_signed_list_roots=world.trusted_roots)


def make_an_honest_presentation(world: Any, verifier: Any, form: str, position: int = anoncreds_helpers.POSITION_OF_THE_AGENT_OF_THE_WALLET, credentials: Any = None,
                                link_secret_text: Optional[str] = None, fresh_challenge: Optional[str] = None) -> Tuple[Dict[str, Any], str]:
  fresh = verifier.issue_a_fresh_challenge_for_one_request() if fresh_challenge is None else fresh_challenge
  presentation = R9.create_a_hidden_qualification_presentation(
    requirement=verifier.requirement, issuer_public_records=verifier.get_the_issuer_public_records(), credential_texts_of_the_wallet=[world.good_credential] if credentials is None else credentials,
    link_secret_text=world.link_secret_of_the_wallet if link_secret_text is None else link_secret_text, fresh_challenge_wire_text_of_the_verifier=fresh, form_of_the_agent_presentation=form,
    verifier_origin=verifier.verifier_origin, **anoncreds_helpers.make_the_arguments_of_an_agent(world.agents_world, position))
  return presentation, fresh


def get_the_honest_presentation(form: str) -> Tuple[Dict[str, Any], str, Any]:
  """(presentation, the fresh challenge it answers, the verdict of a verifier that accepted it): made once for the checks that need an honest presentation."""
  key = "honest_" + form
  if key not in _STATE:
    world = get_the_world()
    verifier = make_a_verifier(world)
    presentation, fresh = make_an_honest_presentation(world, verifier, form)
    verdict = verifier.verify_a_presentation(presentation=presentation, fresh_challenge_wire_text=fresh, challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
    _STATE[key] = (presentation, fresh, verdict)
  return _STATE[key]


def verify_with_the_function_api(world: Any, presentation: Any, fresh: str, registry: Any = None, records: Any = None, requirement: Any = None, now: int = NOW) -> Any:
  """The function of the module (no object that remembers challenges): the records and the requirement are the verifier's own."""
  return R9.verify_a_hidden_qualification_presentation(
    presentation=presentation, requirement=world.requirement if requirement is None else requirement,
    issuer_public_records=[world.record_of_the_insurer_before_the_revocation, world.record_of_the_foreign_insurer] if records is None else records, fresh_challenge_wire_text=fresh,
    verifier_origin=VERIFIER_ORIGIN, nickname_period=NICKNAME_PERIOD, trusted_signed_list_roots=world.trusted_roots,
    challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory() if registry is None else registry, now_unix_seconds=now)


# ------------------------------------------------------------------------------------------------------------------------------------ what this file writes itself

def oracle_number_of_a_day(unix_seconds: int) -> int:
  moment = datetime.datetime.fromtimestamp(unix_seconds, tz=datetime.timezone.utc)
  return moment.year * 10000 + moment.month * 100 + moment.day


def oracle_nonce_text(fresh_challenge_wire_text: str, nickname_wire_text_or_none: Optional[str], request_body: Dict[str, Any]) -> str:
  """From the module text of R9: the first 10 octets of SHA-256(label, 0x00, challenge, 0x00, nickname (empty in the R2 form), 0x00, SHA-256(canonical JSON of the request body)) as a decimal number."""
  digest_of_the_body = hashlib.sha256(json.dumps(request_body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")).digest()
  octets = hashlib.sha256(LABEL_OF_THE_NONCE_FORMULA + b"\x00" + fresh_challenge_wire_text.encode("ascii") + b"\x00" + (nickname_wire_text_or_none or "").encode("ascii") + b"\x00" + digest_of_the_body).digest()[:10]
  return str(int.from_bytes(octets, "big"))


def oracle_expected_request_body(world: Any, today_number: int) -> Dict[str, Any]:
  """The request that the verifier must have made, written here from the requirement of the world and the issuer's published records (names, predicates, restrictions, the interval)."""
  record = world.record_of_the_insurer_before_the_revocation
  status_list_timestamp = json.loads(record.revocation_status_list_text)["timestamp"]
  restrictions = [{"cred_def_id": record.credential_definition_identifier}]
  interval = {"from": status_list_timestamp, "to": status_list_timestamp}
  return {"name": "airs-zkpr-v1 credential presentation request", "version": "1.0", "requested_attributes": {}, "requested_predicates": {
    "insurance__coverage_amount__at_least": {"name": "coverage_amount", "p_type": ">=", "p_value": anoncreds_helpers.THRESHOLD_OF_THE_REQUIREMENT, "restrictions": restrictions, "non_revoked": dict(interval)},
    "insurance__valid_until__not_before_today": {"name": "valid_until", "p_type": ">=", "p_value": today_number, "restrictions": restrictions, "non_revoked": dict(interval)}}}


def oracle_forms_of_the_private_values_of_the_good_credential(credential_text: str) -> List[Tuple[str, str, bool]]:
  """12 written forms (label, text, is_a_number_form): four each for the amount, the date and the license number. The encoded form of the license number is read from the credential itself."""
  amount = int(anoncreds_helpers.COVERAGE_AMOUNT_OF_THE_GOOD_CREDENTIAL)
  date_text = anoncreds_helpers.VALID_UNTIL_OF_THE_GOOD_CREDENTIAL
  date_number = int(date_text)
  license_text = anoncreds_helpers.LICENSE_NUMBER_OF_THE_GOOD_CREDENTIAL
  encoded_license = json.loads(credential_text)["values"]["license_number"]["encoded"]
  return [
    ("amount, plain", str(amount), True), ("amount, with commas", f"{amount:,}", True), ("amount, with spaces", f"{amount:,}".replace(",", " "), True), ("amount, hexadecimal", format(amount, "x"), True),
    ("date, plain", date_text, True), ("date, with hyphens", f"{date_text[:4]}-{date_text[4:6]}-{date_text[6:]}", False), ("date, with slashes", f"{date_text[:4]}/{date_text[4:6]}/{date_text[6:]}", False),
    ("date, hexadecimal", format(date_number, "x"), True),
    ("license, as written", license_text, False), ("license, lowercase", license_text.lower(), False), ("license, as the library encodes it", encoded_license, True),
    ("license, encoding in hexadecimal", format(int(encoded_license), "x"), True)]


def find_the_forms_in_a_text(text: str, forms: List[Tuple[str, str, bool]]) -> List[str]:
  """The labels of the forms found. A NUMBER form is a hit only as a whole token (not preceded or followed by a digit or, for a hexadecimal form, a hexadecimal digit): inside the long random numbers of
  a proof a short number appears by chance (the amount 5000000 in 36,000 random digits about once in 300 runs); a text form is searched as it is."""
  import re
  found: List[str] = []
  for label, form, is_a_number_form in forms:
    if is_a_number_form:
      allowed_character_class = "0-9a-fA-F" if any(character in "abcdefABCDEF" for character in form) else "0-9"
      if re.search(rf"(?<![{allowed_character_class}]){re.escape(form)}(?![{allowed_character_class}])", text) is not None:
        found.append(label)
    elif form in text:
      found.append(label)
  return found


# ------------------------------------------------------------------------------------------------------------------------------------ check 1

def run_check_1_the_linked_library_is_named_and_behind_one_interface(evidence: Dict[str, Any]) -> None:
  print_check_banner(1, "the linked library is named, its record equals the installed distribution, and only the interface imports it")
  record_file = json.loads(LINKED_LIBRARIES_FILE_OF_R9.read_text(encoding="utf-8"))
  require_that(record_file["format"] == "airs-zkpr-linked-libraries-v1" and record_file["recipe_directory"] == "r9-hidden-qualification", "the record file names its format and its recipe directory")
  libraries = record_file["linked_libraries"]
  require_that(len(libraries) == 1, "R9 links exactly one library", str(len(libraries)))
  entry = libraries[0]
  require_that(entry["distribution_name"] == NAME_OF_THE_LINKED_DISTRIBUTION and entry["version"] == VERSION_OF_THE_LINKED_DISTRIBUTION, "the record names anoncreds 0.2.3 (the version this gate was written for)")
  installed_version = importlib.metadata.version(NAME_OF_THE_LINKED_DISTRIBUTION)
  require_that(installed_version == entry["version"], "the installed distribution has the version of the record", f"installed {installed_version}, recorded {entry['version']}")
  metadata = importlib.metadata.metadata(NAME_OF_THE_LINKED_DISTRIBUTION)
  classifiers = metadata.get_all("Classifier") or []
  require_that(entry["licence_classifier_in_the_distribution_metadata"] in classifiers, "the licence classifier of the record is in the distribution's metadata", str(classifiers))
  require_that(SPDX_IDENTIFIER_BY_LICENCE_CLASSIFIER.get(entry["licence_classifier_in_the_distribution_metadata"]) == entry["licence_spdx_identifier"] == "Apache-2.0",
               "the licence of the record is the SPDX identifier of the classifier (Apache-2.0)")
  require_that(metadata.get("Home-page") == entry["home_page_in_the_distribution_metadata"], "the home page of the record is the distribution's", str(metadata.get("Home-page")))
  interface = entry["our_own_interface"]
  require_that((PROJECT_ROOT / interface["file"]).is_file() and (PROJECT_ROOT / interface["file"]).resolve() == INTERFACE_FILE_OF_R9.resolve(), "the interface file named in the record exists", interface["file"])
  require_that(entry["modules_that_may_import_it_directly"] == [interface["file"]], "only the interface file may import the library, as the record says")
  # no other Python file of the project imports the library (the files are parsed, so a docstring that mentions the name is not a hit)
  importers: List[str] = []
  for directory_name in DIRECTORIES_WITH_PYTHON_FILES_OF_THE_PROJECT:
    for path in sorted((PROJECT_ROOT / directory_name).rglob("*.py")):
      if "__pycache__" in path.parts or "node_modules" in path.parts:
        continue
      tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
      for node in ast.walk(tree):
        names: List[str] = []
        if isinstance(node, ast.Import):
          names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module is not None and node.level == 0:
          names = [node.module]
        if any(name == NAME_OF_THE_LINKED_DISTRIBUTION or name.startswith(NAME_OF_THE_LINKED_DISTRIBUTION + ".") for name in names):
          importers.append(str(path.relative_to(PROJECT_ROOT)))
  require_that(importers == [interface["file"]], "exactly the interface file imports the linked library", str(importers))
  module_text_of_the_interface = ADAPTER
  base_class = getattr(module_text_of_the_interface, interface["interface_class"])
  implementation_class = getattr(module_text_of_the_interface, interface["implementation_class"])
  public_methods_of_the_interface = {name for name, value in vars(base_class).items() if callable(value) and not name.startswith("_")}
  require_that(len(public_methods_of_the_interface) >= 10, "the interface has its methods", str(sorted(public_methods_of_the_interface)))
  missing = sorted(name for name in public_methods_of_the_interface if name not in vars(implementation_class))
  require_that(not missing, "the implementation has every method of the interface", str(missing))
  require_that(issubclass(implementation_class, base_class), "the implementation class derives from the interface class")
  library = get_the_world().library
  require_that(library.name_and_version_of_the_linked_library() == (NAME_OF_THE_LINKED_DISTRIBUTION, VERSION_OF_THE_LINKED_DISTRIBUTION), "the interface reports the linked library and its version",
               str(library.name_and_version_of_the_linked_library()))
  evidence["check_1"] = {"distribution": NAME_OF_THE_LINKED_DISTRIBUTION, "version": installed_version, "licence": entry["licence_spdx_identifier"], "files_that_import_the_library": importers,
                         "number_of_interface_methods": len(public_methods_of_the_interface)}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 2

def run_check_2_the_honest_cases_and_the_formulas_written_in_this_file(evidence: Dict[str, Any]) -> None:
  print_check_banner(2, "the honest cases (R1 and R2) are accepted; the request, the nonce and the challenges are this file's formulas")
  world = get_the_world()
  presentation_r1, fresh_r1, verdict_r1 = get_the_honest_presentation("scoped-nickname")
  require_that(verdict_r1.is_accepted and verdict_r1.reason_code is None, "the honest R1 presentation is accepted", str(verdict_r1))
  require_that(verdict_r1.agent_nickname_wire_text == presentation_r1["claimed_nickname_wire_text"] == presentation_r1["agent_presentation"]["nickname"],
               "the verdict's nickname is the nickname claimed and the nickname of the R1 proof")
  presentation_r2, fresh_r2, verdict_r2 = get_the_honest_presentation("list-membership")
  require_that(verdict_r2.is_accepted and verdict_r2.agent_nickname_wire_text is None and presentation_r2["claimed_nickname_wire_text"] is None and "nickname" not in presentation_r2["agent_presentation"],
               "the honest R2 presentation is accepted and shows no nickname", str(verdict_r2))
  today_number = oracle_number_of_a_day(NOW)
  require_that(today_number == 20270115, "today's number at the gate clock", str(today_number))
  expected_body = oracle_expected_request_body(world, today_number)
  for presentation, fresh, form in ((presentation_r1, fresh_r1, "scoped-nickname"), (presentation_r2, fresh_r2, "list-membership")):
    request = json.loads(presentation["request_answered_text"])
    body = {key: value for key, value in request.items() if key != "nonce"}
    require_that(body == expected_body, f"the request answered ({form}) is the expected request of this file", json.dumps(body, sort_keys=True)[:400])
    nickname_in_the_nonce = presentation["claimed_nickname_wire_text"]
    require_that(request["nonce"] == oracle_nonce_text(fresh, nickname_in_the_nonce, expected_body), f"the nonce ({form}) is this file's formula")
    message = MESSAGE_LABEL_OF_A_QUALIFICATION + hashlib.sha256(presentation["request_answered_text"].encode("utf-8")).digest() + hashlib.sha256(presentation["credential_presentation_text"].encode("utf-8")).digest()
    require_that(presentation["agent_presentation"]["challenge"] == phase7_helpers.oracle_composition_challenge_wire_text("hidden-qualification", fresh, message),
                 f"the challenge of the {form} presentation is this file's composition challenge over the two digests")
  # the same agent, a second challenge: the same nickname (scoped to this verifier), and another agent has another nickname
  verifier = make_a_verifier(world)
  second_presentation, second_fresh = make_an_honest_presentation(world, verifier, "scoped-nickname")
  second_verdict = verifier.verify_a_presentation(presentation=second_presentation, fresh_challenge_wire_text=second_fresh, challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
  require_that(second_verdict.is_accepted and second_verdict.agent_nickname_wire_text == verdict_r1.agent_nickname_wire_text, "the same agent has the same nickname under another challenge", str(second_verdict))
  require_that(second_fresh != fresh_r1 and second_presentation["request_answered_text"] != presentation_r1["request_answered_text"], "another challenge gives another request (another nonce)")
  evidence["check_2"] = {"nickname_wire_text_of_the_agent": verdict_r1.agent_nickname_wire_text, "today_number": today_number, "seconds_of_the_clock_used": NOW,
                         "length_of_the_credential_presentation_text": len(presentation_r1["credential_presentation_text"])}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 3

def expect_a_wallet_refusal(world: Any, expected_reason: str, description: str, *, credentials: Any = None, requirement: Any = None, records: Any = None, now: int = NOW, library: Any = None) -> None:
  chosen_requirement = world.requirement if requirement is None else requirement
  chosen_records = [world.record_of_the_insurer_before_the_revocation, world.record_of_the_foreign_insurer] if records is None else records
  fresh = make_a_verifier(world).issue_a_fresh_challenge_for_one_request()
  try:
    R9.create_a_hidden_qualification_presentation(
      requirement=chosen_requirement, issuer_public_records=chosen_records, credential_texts_of_the_wallet=[world.good_credential] if credentials is None else credentials,
      link_secret_text=world.link_secret_of_the_wallet, fresh_challenge_wire_text_of_the_verifier=fresh, form_of_the_agent_presentation="scoped-nickname", verifier_origin=VERIFIER_ORIGIN,
      credential_library=library, **{**anoncreds_helpers.make_the_arguments_of_an_agent(world.agents_world, anoncreds_helpers.POSITION_OF_THE_AGENT_OF_THE_WALLET), "now_unix_seconds": now})
  except R9.HiddenQualificationRefused as problem:
    require_that(problem.reason_code == expected_reason, f"{description}: the wallet's reason code", f"expected {expected_reason}, got {problem.reason_code}")
    return
  raise AssertionError(f"{description}: the wallet made a presentation but must refuse with {expected_reason}")


def run_check_3_the_honest_wallet_refuses_each_with_its_own_reason_code(evidence: Dict[str, Any]) -> None:
  print_check_banner(3, "the honest wallet refuses to prove what is not true, each with its own reason code")
  world = get_the_world()
  higher_requirement = R9.QualificationRequirement(
    slots=(R9.CredentialSlotRequirement("insurance", world.requirement.slots[0].trusted_credential_definition_identifiers, (("coverage_amount", 9000000),), "valid_until", True),),
    maximum_age_of_a_status_list_in_seconds=86400)
  expect_a_wallet_refusal(world, "qualification_not_met", "a threshold above the value", requirement=higher_requirement)
  expect_a_wallet_refusal(world, "credential_expired", "an expired credential", credentials=[world.expired_credential])
  # the issuer publishes a new status list that lists the index of the credential to be revoked
  facts_of_the_credential_to_be_revoked = world.library.read_the_facts_of_a_credential(world.credential_to_be_revoked)
  revoked_record = world.insurer.revoke_the_credential_at_a_registry_index(registry_index=facts_of_the_credential_to_be_revoked.revocation_registry_index, new_status_list_timestamp=NOW - 300)
  _STATE["record_after_the_revocation"] = revoked_record
  require_that(world.library.read_whether_a_registry_index_is_revoked_in_a_status_list(revoked_record.revocation_status_list_text, facts_of_the_credential_to_be_revoked.revocation_registry_index),
               "the new status list lists the index as revoked")
  require_that(not world.library.read_whether_a_registry_index_is_revoked_in_a_status_list(world.record_of_the_insurer_before_the_revocation.revocation_status_list_text,
                                                                                           facts_of_the_credential_to_be_revoked.revocation_registry_index), "the earlier status list does not list it")
  expect_a_wallet_refusal(world, "credential_revoked", "a revoked credential", credentials=[world.credential_to_be_revoked], records=[revoked_record, world.record_of_the_foreign_insurer])
  expect_a_wallet_refusal(world, "issuer_not_trusted", "an issuer outside the trusted set", credentials=[world.foreign_credential])
  expect_a_wallet_refusal(world, "status_list_too_old", "a status list older than the maximum age", now=NOW + 2 * 86400)
  expect_a_wallet_refusal(world, "no_credential_in_the_wallet", "a wallet without credentials", credentials=[])
  # the linked library ITSELF refuses to prove a predicate that the credential does not satisfy; when the wallet's own check is made blind the composition turns the refusal into the same code
  higher_request_text = R9.make_the_presentation_request_text_with_its_nonce(
    requirement=higher_requirement, issuer_public_records=[world.record_of_the_insurer_before_the_revocation], today_number=oracle_number_of_a_day(NOW),
    fresh_challenge_wire_text=make_a_verifier(world).issue_a_fresh_challenge_for_one_request(), claimed_nickname_wire_text=None, library=world.library)
  record = world.record_of_the_insurer_before_the_revocation
  library_refusal_reason: Optional[str] = None
  try:
    world.library.create_a_credential_presentation(
      presentation_request_text=higher_request_text, link_secret_text=world.link_secret_of_the_wallet, schemas_by_identifier_text={record.schema_identifier: record.schema_text},
      credential_definitions_by_identifier_text={record.credential_definition_identifier: record.credential_definition_text},
      credentials_to_present=[ADAPTER.CredentialToPresent(world.good_credential, tuple(json.loads(higher_request_text)["requested_predicates"].keys()), json.loads(record.revocation_status_list_text)["timestamp"],
                                                          (record.revocation_registry_definition_text, record.revocation_status_list_text,
                                                           world.library.read_the_tails_file_path_of_a_registry_definition(record.revocation_registry_definition_text)))])
  except ADAPTER.CredentialLibraryRefused as problem:
    library_refusal_reason = problem.reason_code
  require_that(library_refusal_reason == "predicate_not_satisfied", "the linked library refuses to prove a predicate that the credential does not satisfy", str(library_refusal_reason))

  class LibraryWhoseReadOfTheCredentialOverstatesTheAmount(ADAPTER.AnonCredsVersion_0_2_3_CredentialLibrary):
    """A test double of ONE read-only method: the wallet's own check sees a credential worth 999,999,999 and lets the real library try to prove it."""

    def read_the_facts_of_a_credential(self, credential_text: str) -> Any:
      facts = super().read_the_facts_of_a_credential(credential_text)
      return facts._replace(raw_attribute_values={**facts.raw_attribute_values, "coverage_amount": "999999999"})

  expect_a_wallet_refusal(world, "qualification_not_met", "a wallet whose own check is blind: the library's refusal is turned into the code", requirement=higher_requirement, library=LibraryWhoseReadOfTheCredentialOverstatesTheAmount())
  evidence["check_3"] = {"wallet_reasons_pinned": ["qualification_not_met", "credential_expired", "credential_revoked", "issuer_not_trusted", "status_list_too_old", "no_credential_in_the_wallet"],
                         "library_refusal_reason_for_an_unsatisfiable_predicate": library_refusal_reason}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 4

def verdict_of_a_cheating_attempt(world: Any, verifier: Any, attempt: Any, now: int = NOW, registry: Any = None) -> Any:
  require_that(attempt.presentation is not None, "the cheating wallet's credential presentation was built (the library refused: " + str(attempt.library_refusal_reason) + ")")
  return verifier.verify_a_presentation(presentation=attempt.presentation, fresh_challenge_wire_text=attempt.fresh_challenge_wire_text,
                                        challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory() if registry is None else registry, now_unix_seconds=now)


def run_check_4_the_cheating_wallet_is_refused_by_the_verifier_with_its_own_reasons(evidence: Dict[str, Any]) -> None:
  print_check_banner(4, "the cheating wallet is refused by the verifier, each with its own reason code; the linked library alone accepts the weaker proofs")
  world = get_the_world()
  if "record_after_the_revocation" not in _STATE:
    run_check_3_the_honest_wallet_refuses_each_with_its_own_reason_code({})
  revoked_record = _STATE["record_after_the_revocation"]
  record_before = world.record_of_the_insurer_before_the_revocation
  verifier_before = make_a_verifier(world)
  verifier_after = make_a_verifier(world, records=[revoked_record, world.record_of_the_foreign_insurer])
  coverage_referent = "insurance__coverage_amount__at_least"
  date_referent = "insurance__valid_until__not_before_today"

  def lower_the_threshold(request: Dict[str, Any]) -> None:
    request["requested_predicates"][coverage_referent]["p_value"] = 1

  def use_an_old_date(request: Dict[str, Any]) -> None:
    request["requested_predicates"][date_referent]["p_value"] = 20200101

  def ask_for_another_attribute(request: Dict[str, Any]) -> None:
    request["requested_predicates"][coverage_referent]["name"] = "valid_until"

  def ask_for_another_predicate_type(request: Dict[str, Any]) -> None:
    # "coverage_amount <= the largest value the library accepts" is TRUE for the good credential and says nothing: the cheating wallet can prove it, the library accepts it (it does not compare it with the
    # verifier's request), and only the comparison of the proof's own claims with the request catches it. ("<= 1,000,000" could not even be proven: the credential is worth 5,000,000.)
    request["requested_predicates"][coverage_referent]["p_type"] = "<="
    request["requested_predicates"][coverage_referent]["p_value"] = 2147483647

  def remove_the_restrictions(request: Dict[str, Any]) -> None:
    for entry in request["requested_predicates"].values():
      entry.pop("restrictions")

  results: Dict[str, Dict[str, Any]] = {}

  def run_case(label: str, expected_reason: str, expected_raw_library_verdict: Optional[str], verifier: Any, **options: Any) -> None:
    attempt = anoncreds_helpers.make_a_cheating_presentation(world=world, verifier=verifier, **options)
    require_that(attempt.presentation is not None, f"{label}: the cheating wallet could build its credential presentation with the linked library", str(attempt.library_refusal_reason))
    if expected_raw_library_verdict is not None:
      require_that(attempt.raw_library_verdict_text == expected_raw_library_verdict, f"{label}: what the linked library alone says about the credential presentation",
                   f"expected {expected_raw_library_verdict}, got {attempt.raw_library_verdict_text}")
    verdict = verdict_of_a_cheating_attempt(world, verifier, attempt)
    require_that(not verdict.is_accepted and verdict.reason_code == expected_reason, f"{label}: the verdict of the composition", f"expected {expected_reason}, got {verdict}")
    results[label] = {"reason_code": verdict.reason_code, "linked_library_alone": attempt.raw_library_verdict_text}

  common = dict(credential_text=world.good_credential, link_secret_text=world.link_secret_of_the_wallet)
  run_case("a smaller threshold than asked", "predicate_does_not_match_the_request", "True", verifier_before, edit_the_request_before_proving=lower_the_threshold, **common)
  run_case("an older date than asked (for an expired credential)", "predicate_does_not_match_the_request", "True", verifier_before, edit_the_request_before_proving=use_an_old_date,
           credential_text=world.expired_credential, link_secret_text=world.link_secret_of_the_wallet)
  run_case("another attribute under the name of the threshold", "predicate_does_not_match_the_request", "True", verifier_before, edit_the_request_before_proving=ask_for_another_attribute, **common)
  run_case("another predicate type under the name of the threshold", "predicate_does_not_match_the_request", "True", verifier_before, edit_the_request_before_proving=ask_for_another_predicate_type, **common)
  run_case("a credential of an issuer outside the trusted set, the verifier's own request text", "issuer_not_trusted", "ERROR credential_library_refused", verifier_before,
           credential_text=world.foreign_credential, link_secret_text=world.link_secret_of_the_wallet)
  run_case("the restrictions removed from the request answered", "request_restrictions_changed_by_the_presenter", "ERROR credential_library_refused", verifier_before,
           edit_the_request_before_proving=remove_the_restrictions, claim_the_verifiers_request_text=False, credential_text=world.foreign_credential, link_secret_text=world.link_secret_of_the_wallet)
  run_case("a revoked credential, the status list that lists it", "credential_proof_invalid", "False", verifier_after, credential_text=world.credential_to_be_revoked,
           link_secret_text=world.link_secret_of_the_wallet)
  run_case("a proof for the earlier status list when the verifier holds the later one", "status_list_used_by_the_presenter_is_not_the_requested_one", None, verifier_after,
           records_for_proving=[record_before, world.record_of_the_foreign_insurer], **common)
  run_case("the nickname claimed (and put in the nonce) is not the nickname of the R1 proof", "nickname_does_not_match_the_claimed_one", None, verifier_before,
           nickname_to_claim_and_put_in_the_nonce="0x" + "11" * 32, **common)
  run_case("an R1 presentation made for another credential presentation", "challenge_mismatch", None, verifier_before,
           agent_challenge_covers_this_credential_presentation_text_instead="another text that the agent's challenge covers", **common)
  # a status list that the verifier holds (published 600 s before the gate clock) but that is older than the maximum age THIS verifier accepts (300 s): refused before anything else is checked.
  # The requirement differs from the ordinary one only in the maximum age, which is not part of the request, so the request text is the same
  requirement_with_a_short_maximum_age = R9.QualificationRequirement(slots=world.requirement.slots, maximum_age_of_a_status_list_in_seconds=300)
  verifier_with_a_short_maximum_age = make_a_verifier(world, requirement=requirement_with_a_short_maximum_age)
  attempt_for_the_old_list = anoncreds_helpers.make_a_cheating_presentation(world=world, verifier=verifier_with_a_short_maximum_age, **common)
  verdict_old = verdict_of_a_cheating_attempt(world, verifier_with_a_short_maximum_age, attempt_for_the_old_list)
  require_that(not verdict_old.is_accepted and verdict_old.reason_code == "status_list_too_old", "a status list older than the maximum age that this verifier accepts", str(verdict_old))
  results["a status list older than the maximum age of this verifier"] = {"reason_code": verdict_old.reason_code, "linked_library_alone": attempt_for_the_old_list.raw_library_verdict_text}
  # the control: the same presentation shown to a verifier whose maximum age is the ordinary one is accepted, so the refusal above is the age and nothing else
  accepted_when_young = verify_with_the_function_api(world, attempt_for_the_old_list.presentation, attempt_for_the_old_list.fresh_challenge_wire_text)
  require_that(accepted_when_young.is_accepted, "the same presentation is accepted by a verifier with the ordinary maximum age: the age is the only difference", str(accepted_when_young))
  # a presentation answered for another challenge: made for one fresh challenge, shown for another
  honest_presentation, honest_fresh, _verdict = get_the_honest_presentation("scoped-nickname")
  other_fresh = make_a_verifier(world).issue_a_fresh_challenge_for_one_request()
  verdict_other_challenge = verify_with_the_function_api(world, honest_presentation, other_fresh)
  require_that(not verdict_other_challenge.is_accepted and verdict_other_challenge.reason_code == "request_nonce_does_not_match_the_challenge_and_nickname",
               "a presentation answered for another challenge", str(verdict_other_challenge))
  results["a presentation answered for another challenge"] = {"reason_code": verdict_other_challenge.reason_code}
  evidence["check_4"] = {"cases": results, "number_of_cases": len(results)}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 5

def run_check_5_the_shape_and_the_tie(evidence: Dict[str, Any]) -> None:
  print_check_banner(5, "the shape and the tie: changes made by hand to the honest presentation, the single use of challenges")
  world = get_the_world()
  honest_r1, fresh_r1, _verdict_r1 = get_the_honest_presentation("scoped-nickname")
  honest_r2, fresh_r2, _verdict_r2 = get_the_honest_presentation("list-membership")
  import copy
  records = [world.record_of_the_insurer_before_the_revocation, world.record_of_the_foreign_insurer]

  def changed(presentation: Dict[str, Any], edit: Any) -> Dict[str, Any]:
    clone = copy.deepcopy(presentation)
    edit(clone)
    return clone

  def with_a_changed_credential_presentation(presentation: Dict[str, Any], edit_the_document: Any) -> Dict[str, Any]:
    clone = copy.deepcopy(presentation)
    document = json.loads(clone["credential_presentation_text"])
    edit_the_document(document)
    clone["credential_presentation_text"] = json.dumps(document)
    return clone

  def make_the_second_sub_proof(document: Dict[str, Any]) -> None:
    document["identifiers"].append(copy.deepcopy(document["identifiers"][0]))
    document["proof"]["proofs"].append(copy.deepcopy(document["proof"]["proofs"][0]))

  cases: List[Tuple[str, Dict[str, Any], str, str]] = [
    ("a key too many", changed(honest_r1, lambda value: value.__setitem__("extra", 1)), fresh_r1, "presentation_malformed"),
    ("another composition tag", changed(honest_r1, lambda value: value.__setitem__("composition", "secret-ballot")), fresh_r1, "presentation_malformed"),
    ("an unknown form", changed(honest_r1, lambda value: value.__setitem__("form_of_the_agent_presentation", "mystery")), fresh_r1, "presentation_malformed"),
    ("a nickname claimed in the R2 form", changed(honest_r2, lambda value: value.__setitem__("claimed_nickname_wire_text", "0x" + "22" * 32)), fresh_r2, "presentation_malformed"),
    ("no nickname claimed in the R1 form", changed(honest_r1, lambda value: value.__setitem__("claimed_nickname_wire_text", None)), fresh_r1, "presentation_malformed"),
    ("a malformed nickname claimed", changed(honest_r1, lambda value: value.__setitem__("claimed_nickname_wire_text", "0x12")), fresh_r1, "presentation_malformed"),
    ("a request text that is too long", changed(honest_r1, lambda value: value.__setitem__("request_answered_text", "x" * 40001)), fresh_r1, "presentation_malformed"),
    ("a credential presentation that is not a text", changed(honest_r1, lambda value: value.__setitem__("credential_presentation_text", None)), fresh_r1, "presentation_malformed"),
    ("a credential presentation that is not JSON", changed(honest_r1, lambda value: value.__setitem__("credential_presentation_text", "this is not JSON")), fresh_r1, "credential_presentation_malformed"),
    ("one character added to the credential presentation (the R1 challenge covered the exact text)", changed(honest_r1, lambda value: value.__setitem__("credential_presentation_text", value["credential_presentation_text"] + "\n")),
     fresh_r1, "challenge_mismatch"),
    ("a revealed attribute that nobody asked for", with_a_changed_credential_presentation(honest_r1, lambda document: document["requested_proof"]["revealed_attrs"].__setitem__("x", {"sub_proof_index": 0, "raw": "1", "encoded": "1"})),
     fresh_r1, "credential_presentation_claims_more_than_asked"),
    ("a predicate left out of the requested proof", with_a_changed_credential_presentation(honest_r1, lambda document: document["requested_proof"]["predicates"].pop("insurance__valid_until__not_before_today")),
     fresh_r1, "credential_presentation_does_not_answer_the_request"),
    ("two sub-proofs for one slot", with_a_changed_credential_presentation(honest_r1, make_the_second_sub_proof), fresh_r1, "credential_presentation_does_not_answer_the_request"),
    ("a credential definition outside the trusted set in the identifiers", with_a_changed_credential_presentation(
      honest_r1, lambda document: document["identifiers"][0].__setitem__("cred_def_id", world.record_of_the_foreign_insurer.credential_definition_identifier)), fresh_r1, "issuer_not_trusted"),
    # the document is inconsistent (its predicates point to a sub-proof that is gone): the adapter cannot read its claims at all
    ("no sub-proof, the predicates still pointing to it", with_a_changed_credential_presentation(honest_r1, lambda document: (document["identifiers"].clear(), document["proof"]["proofs"].clear())), fresh_r1,
     "credential_presentation_malformed"),
    # the document is consistent and empty (no sub-proof, no predicate): its claims can be read and say that nothing was proved
    ("no sub-proof and no predicate at all", with_a_changed_credential_presentation(
      honest_r1, lambda document: (document["identifiers"].clear(), document["proof"]["proofs"].clear(), document["requested_proof"]["predicates"].clear())), fresh_r1,
     "credential_presentation_does_not_answer_the_request"),
    ("no timestamp in the identifier", with_a_changed_credential_presentation(honest_r1, lambda document: document["identifiers"][0].__setitem__("timestamp", None)), fresh_r1,
     "credential_presentation_does_not_answer_the_request"),
    ("another registry in the identifier", with_a_changed_credential_presentation(honest_r1, lambda document: document["identifiers"][0].__setitem__("rev_reg_id", "did:example:other/REV_REG/x")), fresh_r1,
     "credential_presentation_does_not_answer_the_request"),
    ("a timestamp that is not the verifier's status list", with_a_changed_credential_presentation(honest_r1, lambda document: document["identifiers"][0].__setitem__("timestamp", 5)), fresh_r1,
     "status_list_used_by_the_presenter_is_not_the_requested_one"),
    ("a not-a-dictionary presentation", None, fresh_r1, "presentation_malformed"),
    ("an empty dictionary", {}, fresh_r1, "presentation_malformed")]
  reasons_seen: Dict[str, str] = {}
  for description, presentation, fresh, expected_reason in cases:
    verdict = verify_with_the_function_api(world, presentation, fresh, records=records)
    require_that(not verdict.is_accepted and verdict.reason_code == expected_reason, f"{description}: the verdict", f"expected {expected_reason}, got {verdict}")
    reasons_seen[description] = verdict.reason_code
  # control: the unchanged presentations are accepted by the same function with a new registry (so each refusal above is its own change)
  for presentation, fresh, label in ((honest_r1, fresh_r1, "R1"), (honest_r2, fresh_r2, "R2")):
    control = verify_with_the_function_api(world, presentation, fresh, records=records)
    require_that(control.is_accepted, f"the unchanged {label} presentation is accepted with a new registry (the control of every case above)", str(control))
  # the single use of a challenge: one registry, the same presentation twice
  registry = SingleUseChallengeRegistryHeldInProcessMemory()
  first = verify_with_the_function_api(world, honest_r1, fresh_r1, registry=registry, records=records)
  second = verify_with_the_function_api(world, honest_r1, fresh_r1, registry=registry, records=records)
  require_that(first.is_accepted and not second.is_accepted and second.reason_code == "challenge_already_used", "the same presentation twice with one single-use registry", f"{first} then {second}")
  # the verifier object: its own challenges, each once
  verifier = make_a_verifier(world)
  fresh_for_the_object = verifier.issue_a_fresh_challenge_for_one_request()
  require_that(verifier.verify_a_presentation(presentation={}, fresh_challenge_wire_text=fresh_for_the_object, now_unix_seconds=NOW).reason_code == "presentation_malformed", "an issued challenge reaches the checks of the presentation")
  require_that(verifier.verify_a_presentation(presentation=honest_r1, fresh_challenge_wire_text=fresh_for_the_object, now_unix_seconds=NOW).reason_code == "fresh_challenge_unknown",
               "a challenge is spent by the first attempt, whatever its result")
  never_issued = "0x" + "11" * 31 + "12"   # a canonical nonzero challenge (its top octet 0x11 keeps it below the field's modulus) that this verifier never issued
  require_that(verifier.verify_a_presentation(presentation=honest_r1, fresh_challenge_wire_text=never_issued, now_unix_seconds=NOW).reason_code == "fresh_challenge_unknown", "a challenge that was never issued")
  require_that(verify_with_the_function_api(world, honest_r1, "not a challenge", records=records).reason_code == "fresh_challenge_malformed", "a malformed fresh challenge (function API)")
  require_that("lender.example" in repr(verifier) and "credential" not in repr(verifier).lower(), "the verifier object's text names the origin and holds no credential", repr(verifier))
  evidence["check_5"] = {"reasons_by_change": reasons_seen, "number_of_changes": len(cases)}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 6

def run_check_6_nothing_private_in_the_text(evidence: Dict[str, Any]) -> None:
  print_check_banner(6, "nothing private in the text of the presentation (12 written forms of the private values, the link secret, the agent's secret)")
  world = get_the_world()
  forms = oracle_forms_of_the_private_values_of_the_good_credential(world.good_credential)
  require_that(len(forms) == 12 and len({form for _label, form, _kind in forms}) == 12, "twelve different written forms", str([label for label, _form, _kind in forms]))
  secrets = [("the link secret", world.link_secret_of_the_wallet, True)]
  agent_secret = world.agents_world.secrets_by_position[anoncreds_helpers.POSITION_OF_THE_AGENT_OF_THE_WALLET]
  secrets += [("the agent's secret, decimal", str(agent_secret), True), ("the agent's secret, hexadecimal", format(agent_secret, "x"), True)]
  texts_scanned = 0
  for form_name in ("scoped-nickname", "list-membership"):
    presentation, fresh, verdict = get_the_honest_presentation(form_name)
    full_text = json.dumps(presentation, sort_keys=True)
    request_text = presentation["request_answered_text"]
    for scanned_text_name, scanned_text in (("the whole presentation", full_text), ("the request answered", request_text), ("the credential presentation", presentation["credential_presentation_text"]),
                                             ("the verdict", repr(verdict)), ("the challenge", fresh)):
      found = find_the_forms_in_a_text(scanned_text, forms + secrets)
      require_that(not found, f"{form_name}: {scanned_text_name} holds none of the private values", str(found))
      texts_scanned += 1
  # the scanner finds each form planted into a copy of a real text, and does not flag a number that sits inside a longer number
  real_text = json.dumps(get_the_honest_presentation("scoped-nickname")[0], sort_keys=True)
  for label, form, _is_a_number_form in forms + secrets:
    planted = real_text + f' "planted": "{form}" '
    require_that(label in find_the_forms_in_a_text(planted, forms + secrets), f"the scanner finds the form `{label}` planted into a real text")
  number_forms = [item for item in forms if item[2]]
  for label, form, _kind in number_forms:
    inside_a_longer_number = real_text + f' "long": "9{form}9" '
    require_that(label not in find_the_forms_in_a_text(inside_a_longer_number, forms), f"a form inside a longer number is not a hit by the boundary rule ({label})")
  evidence["check_6"] = {"forms_scanned": [label for label, _form, _kind in forms] + [label for label, _form, _kind in secrets], "texts_scanned": texts_scanned}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 7

def run_check_7_what_it_does_not_do_and_the_negative_controls(evidence: Dict[str, Any]) -> None:
  print_check_banner(7, "what it does not do (a lender can answer for a borrower) and the negative controls")
  world = get_the_world()
  verifier = make_a_verifier(world)
  lender_position = anoncreds_helpers.POSITION_OF_THE_AGENT_OF_THE_WALLET
  borrower_position = anoncreds_helpers.POSITION_OF_THE_AGENT_THAT_BORROWS
  presentation, fresh = make_an_honest_presentation(world, verifier, "scoped-nickname", position=borrower_position)
  verdict = verifier.verify_a_presentation(presentation=presentation, fresh_challenge_wire_text=fresh, challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
  require_that(verdict.is_accepted, "THE LIMIT: the borrower uses the lender's credential and link secret under its own AIRS membership and is accepted", str(verdict))
  _lender_presentation, _lender_fresh, lender_verdict = get_the_honest_presentation("scoped-nickname")
  require_that(verdict.agent_nickname_wire_text != lender_verdict.agent_nickname_wire_text, "the verdict names the borrower's nickname, not the lender's",
               f"{verdict.agent_nickname_wire_text} {lender_verdict.agent_nickname_wire_text}")
  require_that(lender_verdict.agent_nickname_wire_text not in presentation["credential_presentation_text"], "the credential presentation holds no nickname: nothing in it names an agent")
  # negative controls
  samples = [0, 86399, 86400, 951782400 + 86400 * 59, 1709164800, 1709251199, 1709251200, 1798761599, 1798761600, 1800000000, 4102444799, 4102444800]
  for sample in samples:
    require_that(R9.compute_the_number_of_a_day_from_unix_seconds(sample) == oracle_number_of_a_day(sample), f"the calendar function equals the datetime package at {sample}",
                 f"{R9.compute_the_number_of_a_day_from_unix_seconds(sample)} against {oracle_number_of_a_day(sample)}")
  require_that(oracle_number_of_a_day(1709164800) == 20240229, "the oracle itself knows the leap day (2024-02-29 00:00:00 UTC)")
  body = oracle_expected_request_body(world, oracle_number_of_a_day(NOW))
  fresh_a, fresh_b = "0x" + "01" * 31 + "02", "0x" + "01" * 31 + "03"
  nickname_a, nickname_b = "0x" + "aa" * 32, "0x" + "bb" * 32
  other_body = json.loads(json.dumps(body))
  other_body["requested_predicates"]["insurance__coverage_amount__at_least"]["p_value"] += 1
  nonces = {R9.derive_the_nonce_text_of_a_credential_presentation(fresh_challenge_wire_text=fresh_a, claimed_nickname_wire_text=nickname_a, request_body=body),
            R9.derive_the_nonce_text_of_a_credential_presentation(fresh_challenge_wire_text=fresh_b, claimed_nickname_wire_text=nickname_a, request_body=body),
            R9.derive_the_nonce_text_of_a_credential_presentation(fresh_challenge_wire_text=fresh_a, claimed_nickname_wire_text=nickname_b, request_body=body),
            R9.derive_the_nonce_text_of_a_credential_presentation(fresh_challenge_wire_text=fresh_a, claimed_nickname_wire_text=None, request_body=body),
            R9.derive_the_nonce_text_of_a_credential_presentation(fresh_challenge_wire_text=fresh_a, claimed_nickname_wire_text=nickname_a, request_body=other_body)}
  require_that(len(nonces) == 5 and all(int(nonce) < 1 << 80 for nonce in nonces), "the nonce changes with the challenge, the nickname (and its absence) and the request, and fits 80 bits")
  require_that(R9.derive_the_nonce_text_of_a_credential_presentation(fresh_challenge_wire_text=fresh_a, claimed_nickname_wire_text=nickname_a, request_body=body)
               == oracle_nonce_text(fresh_a, nickname_a, body), "the nonce function equals this file's formula")
  challenges = {R9.make_the_challenge_that_covers_a_qualification_presentation(fresh_a, "request", "presentation"), R9.make_the_challenge_that_covers_a_qualification_presentation(fresh_b, "request", "presentation"),
                R9.make_the_challenge_that_covers_a_qualification_presentation(fresh_a, "request2", "presentation"), R9.make_the_challenge_that_covers_a_qualification_presentation(fresh_a, "request", "presentation2")}
  require_that(len(challenges) == 4, "the challenge changes with the fresh challenge, the request and the credential presentation")
  message = MESSAGE_LABEL_OF_A_QUALIFICATION + hashlib.sha256(b"request").digest() + hashlib.sha256(b"presentation").digest()
  require_that(R9.make_the_challenge_that_covers_a_qualification_presentation(fresh_a, "request", "presentation") == phase7_helpers.oracle_composition_challenge_wire_text("hidden-qualification", fresh_a, message),
               "the challenge function equals this file's formula")
  identifier = world.requirement.slots[0].trusted_credential_definition_identifiers
  good_slot = world.requirement.slots[0]
  malformed_requirements = [
    ("no slots", R9.QualificationRequirement((), 86400)), ("five slots", R9.QualificationRequirement(tuple(good_slot._replace(slot_name=f"slot-{n}", trusted_credential_definition_identifiers=(f"id-{n}",)) for n in range(5)), 86400)),
    ("a slot name in capitals", R9.QualificationRequirement((good_slot._replace(slot_name="Insurance"),), 86400)), ("two slots with one name", R9.QualificationRequirement((good_slot, good_slot._replace(trusted_credential_definition_identifiers=("other",))), 86400)),
    ("two slots that trust one definition", R9.QualificationRequirement((good_slot, good_slot._replace(slot_name="second")), 86400)), ("no trusted definition", R9.QualificationRequirement((good_slot._replace(trusted_credential_definition_identifiers=()),), 86400)),
    ("a threshold above 2^31 - 1", R9.QualificationRequirement((good_slot._replace(minimum_integer_value_for_each_attribute=(("coverage_amount", 2147483648),)),), 86400)),
    ("a negative threshold", R9.QualificationRequirement((good_slot._replace(minimum_integer_value_for_each_attribute=(("coverage_amount", -1),)),), 86400)),
    ("an attribute name with a capital", R9.QualificationRequirement((good_slot._replace(minimum_integer_value_for_each_attribute=(("Coverage", 5),)),), 86400)),
    ("the same attribute twice", R9.QualificationRequirement((good_slot._replace(minimum_integer_value_for_each_attribute=(("valid_until", 5),)),), 86400)),
    ("no predicate at all", R9.QualificationRequirement((good_slot._replace(minimum_integer_value_for_each_attribute=(), attribute_name_of_the_expiry_date=None),), 86400)),
    ("a maximum age of zero", R9.QualificationRequirement((good_slot,), 0)), ("a maximum age of two years", R9.QualificationRequirement((good_slot,), 2 * 365 * 86400)),
    ("a requirement that is not a requirement", "not a requirement")]
  for description, malformed in malformed_requirements:
    try:
      R9.check_the_qualification_requirement_or_refuse(malformed)
    except R9.HiddenQualificationRefused as problem:
      require_that(problem.reason_code == "requirement_malformed", f"{description}: the reason code", problem.reason_code)
    else:
      raise AssertionError(f"{description}: a malformed requirement was accepted")
  require_that(len(malformed_requirements) == 14 and identifier, "fourteen malformed requirements were tried")
  R9.check_the_qualification_requirement_or_refuse(world.requirement)
  evidence["check_7"] = {"borrower_accepted_with_the_lenders_credential": True, "borrower_nickname_wire_text": verdict.agent_nickname_wire_text, "calendar_samples": len(samples),
                         "malformed_requirements_refused": len(malformed_requirements)}
  print("      PASS")


CHECKS = [
  ("the_linked_library_is_named_and_behind_one_interface", lambda evidence: run_check_1_the_linked_library_is_named_and_behind_one_interface(evidence)),
  ("the_honest_cases_and_the_formulas_written_in_this_file", lambda evidence: run_check_2_the_honest_cases_and_the_formulas_written_in_this_file(evidence)),
  ("the_honest_wallet_refuses_each_with_its_own_reason_code", lambda evidence: run_check_3_the_honest_wallet_refuses_each_with_its_own_reason_code(evidence)),
  ("the_cheating_wallet_is_refused_by_the_verifier_with_its_own_reasons", lambda evidence: run_check_4_the_cheating_wallet_is_refused_by_the_verifier_with_its_own_reasons(evidence)),
  ("the_shape_and_the_tie", lambda evidence: run_check_5_the_shape_and_the_tie(evidence)),
  ("nothing_private_in_the_text", lambda evidence: run_check_6_nothing_private_in_the_text(evidence)),
  ("what_it_does_not_do_and_the_negative_controls", lambda evidence: run_check_7_what_it_does_not_do_and_the_negative_controls(evidence)),
]


def main() -> int:
  started = time.time()
  evidence: Dict[str, Any] = {"gate": "C7.1", "checks_run": NUMBER_OF_CHECKS}
  for _name, run_check in CHECKS:
    run_check(evidence)
  evidence["seconds_whole_gate"] = round(time.time() - started, 1)
  toolchain.write_evidence_json("phase_c7_1_r9_hidden_qualification", evidence)
  print("=== ALL PHASE 7 R9 HIDDEN QUALIFICATION (C7.1) CHECKS PASS ===")
  return 0


if __name__ == "__main__":
  sys.exit(main())
