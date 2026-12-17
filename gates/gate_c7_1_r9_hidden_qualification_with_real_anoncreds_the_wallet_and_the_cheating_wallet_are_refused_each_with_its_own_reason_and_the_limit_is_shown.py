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
  8. EVERY LIMIT INSIDE AND OUTSIDE, AND THE REFUSAL OF EVERY MALFORMED INPUT of the module (added after the mutation calibration of this gate on 2026-12-17 showed that the first seven checks did not see
     58 planted defects of the module): 15 requirements that must be accepted (each limit one step inside) and 30 that must be refused (each limit one step outside, each wrong type, each name with a line end
     after it); the issuer records (the same code from the verifier's function, the request-making function and the wallet); the limits of the texts in OCTETS (40000 and 400000, with two-octet characters);
     the claims nobody asked for (a self-attested or an unrevealed attribute, a timestamp where no non-revocation proof was asked) and the CONTROL that a credential that has a registry is accepted in a slot
     that does not ask for non-revocation; the word for each kind of difference between the request answered and the request made; the inputs of the wallet (a bad challenge, an unknown form, an attribute
     that is missing or not a number, a credential that seems to have no registry (a library double of one read-only method), a library that refuses, an agent that is not on the list); and the three
     limits on the line at once (a value equal to the threshold, an expiry date equal to today, a status list exactly as old as the maximum age: accepted, a real proof; one step beyond: refused).
     Added after the second mutation calibration (2026-12-17): the missing record for a slot that does not ask for non-revocation (the same code as a missing registry, told apart only by that slot); the
     ORDER of the checks, shown with library doubles that refuse with another code (an unknown form and a value below the threshold are refused before the library is asked to make a credential
     presentation, because the library's own refusal would come out as the same code or as another); and a library that refuses while it verifies (the verdict is `credential_proof_invalid`).
     This check found two defects of the module: a name followed by a line end was accepted (`$` of a Python pattern), and an honest presentation of a credential that has a revocation registry was
     refused by the verifier when the slot did not ask for non-revocation.
  9. THE ADAPTER OF THE LINKED LIBRARY, EVERY READING AND EVERY REFUSAL: every method of the bare interface raises NotImplementedError (and the table names every public method); the library not installed
     (`credential_library_unavailable`, with a None entry in `sys.modules`); each of six readers refuses what is not a JSON object in a text with `input_malformed` and says which of three it is; each reader
     one by one with the limits inside and outside (a timestamp of 0, the first, the last and one past the last position of a status list, a nonce of ASCII digits and not of other digits of Unicode); the
     claims of a real presentation and of damaged ones (32 rows; this check pins 160 refusals in all); the three codes into which the failures of the linked library are turned (`predicate_not_satisfied`, `status_list_timestamp_invalid` from the
     verification of a timestamp outside the interval of the request, `credential_library_refused` with a message cut to 160 characters) and the library's own refusals; the test issuer (21 refused
     arguments, the longest accepted ones, the capacity of a registry, the revocation of an index; the two rows that hand a number where a text belongs run in a process of their own, because the native
     library ABORTS THE PROCESS on them (return code 139) and the refusal of the adapter is all that stands between the argument and the library). This check found two defects of the test issuer: a
     registry of size N issued only N - 1 credentials (the linked library has no index 0), and the revocation of an index that no credential has was accepted and changed nothing.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_7_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c7_1_r9_hidden_qualification.json
Approximate runtime: about 2 minutes (measured 125 s on the shared machine on 2026-12-17: checks 1-7 about 55 s with the world, check 8 about 40 s, check 9 about 30 s; 15 real proofs and their verifications, the AnonCreds operations of a few seconds).
"""
from __future__ import annotations

import ast
import datetime
import hashlib
import importlib.metadata
import json
import subprocess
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

NUMBER_OF_CHECKS = 9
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


def verify_with_the_function_api(world: Any, presentation: Any, fresh: str, registry: Any = None, records: Any = None, requirement: Any = None, now: int = NOW, credential_library: Any = None) -> Any:
  """The function of the module (no object that remembers challenges): the records and the requirement are the verifier's own. `credential_library`: a library double of the test, or None for the real one."""
  return R9.verify_a_hidden_qualification_presentation(
    presentation=presentation, requirement=world.requirement if requirement is None else requirement,
    issuer_public_records=[world.record_of_the_insurer_before_the_revocation, world.record_of_the_foreign_insurer] if records is None else records, fresh_challenge_wire_text=fresh,
    verifier_origin=VERIFIER_ORIGIN, nickname_period=NICKNAME_PERIOD, trusted_signed_list_roots=world.trusted_roots,
    challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory() if registry is None else registry, now_unix_seconds=now, credential_library=credential_library)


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
  # TWO CALLS WITH ONE CHALLENGE THAT ARRIVE TOGETHER ("Thread-safe" is a claim of the module's text; found by reading the module in the calibration of 2026-12-17: no row held a call inside the check of
  # the challenge, so a verifier object without its lock was not seen). The first call is held inside the lock (the text of its challenge waits when the registry asks for its hash, which is a thing that
  # a caller may hand over); the second call must wait at the lock, and when the first is let go the first reaches the checks of the presentation and the second is refused as `fresh_challenge_unknown`.
  challenge_of_the_race = verifier.issue_a_fresh_challenge_for_one_request()
  waiting_challenge, first_call_is_inside, let_the_first_call_go = phase7_helpers.make_a_text_that_waits_when_a_set_or_a_dictionary_first_asks_for_its_hash(challenge_of_the_race)
  first_result, second_result, second_call_was_held_at_the_lock = phase7_helpers.run_two_calls_so_that_the_second_call_starts_while_the_first_call_is_held_inside_its_critical_section(
    lambda: verifier.verify_a_presentation(presentation={}, fresh_challenge_wire_text=waiting_challenge, now_unix_seconds=NOW),
    lambda: verifier.verify_a_presentation(presentation={}, fresh_challenge_wire_text=challenge_of_the_race, now_unix_seconds=NOW), first_call_is_inside, let_the_first_call_go)
  require_that(second_call_was_held_at_the_lock, "while one call is inside the check of a challenge, a second call waits at the lock of the verifier")
  require_that(not isinstance(first_result, BaseException) and not isinstance(second_result, BaseException)
               and (first_result.reason_code, second_result.reason_code) == ("presentation_malformed", "fresh_challenge_unknown"),
               "of two calls with one challenge that arrive together the first reaches the checks of the presentation and the second is refused as `fresh_challenge_unknown`", f"{first_result!r} and {second_result!r}")
  # THE RECORDS OF THE VERIFIER OBJECT (the module's text: they "can be replaced when an issuer publishes a new status list"; found by the calibration of 2026-12-17: no gate called
  # `replace_the_issuer_public_records`, and no row changed a list after the verifier had been given it, so a verifier that held the caller's list was not seen either).
  if "record_after_the_revocation" not in _STATE:
    run_check_3_the_honest_wallet_refuses_each_with_its_own_reason_code({})
  records_before_the_revocation = [world.record_of_the_insurer_before_the_revocation, world.record_of_the_foreign_insurer]
  records_after_the_revocation = [_STATE["record_after_the_revocation"], world.record_of_the_foreign_insurer]
  list_that_the_caller_keeps = list(records_before_the_revocation)
  verifier_of_the_replacement = make_a_verifier(world, records=list_that_the_caller_keeps)
  list_that_the_caller_keeps[0] = "a record that the caller put there afterwards"
  list_that_the_caller_keeps.append("a record that the caller added afterwards")
  require_that(verifier_of_the_replacement.get_the_issuer_public_records() == tuple(records_before_the_revocation),
               "a verifier holds its own copy of the list of records that it was given: a change of the caller's list afterwards changes nothing")
  presentation_for_the_old_records, fresh_for_the_old_records = make_an_honest_presentation(world, verifier_of_the_replacement, "scoped-nickname")
  list_for_the_replacement = list(records_after_the_revocation)
  verifier_of_the_replacement.replace_the_issuer_public_records(list_for_the_replacement)
  list_for_the_replacement[0] = "a record that the caller put there after the replacement"
  list_for_the_replacement.append("a record that the caller added after the replacement")
  require_that(verifier_of_the_replacement.get_the_issuer_public_records() == tuple(records_after_the_revocation),
               "after the replacement the verifier holds the new records, as its own copy of the list that it was given")
  verdict_after_the_replacement = verifier_of_the_replacement.verify_a_presentation(presentation=presentation_for_the_old_records, fresh_challenge_wire_text=fresh_for_the_old_records, now_unix_seconds=NOW)
  verdict_of_the_function_with_the_old_records = verify_with_the_function_api(world, presentation_for_the_old_records, fresh_for_the_old_records, records=records_before_the_revocation)
  verdict_of_the_function_with_the_new_records = verify_with_the_function_api(world, presentation_for_the_old_records, fresh_for_the_old_records, records=records_after_the_revocation)
  require_that(verdict_of_the_function_with_the_old_records.is_accepted, "control: the presentation that was made for the old records is accepted by the function that is given the old records",
               str(verdict_of_the_function_with_the_old_records))
  require_that(not verdict_of_the_function_with_the_new_records.is_accepted and verdict_after_the_replacement == verdict_of_the_function_with_the_new_records,
               "after the replacement the verifier object judges the presentation as the function judges it with the new records (and does not accept it)",
               f"{verdict_after_the_replacement} and {verdict_of_the_function_with_the_new_records}")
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


# ------------------------------------------------------------------------------------------------------------------------------------ check 8

def make_a_copy_of_a_presentation_with_other_fields(presentation: Dict[str, Any], **other_fields: Any) -> Dict[str, Any]:
  import copy
  clone = copy.deepcopy(presentation)
  clone.update(other_fields)
  return clone


def make_a_copy_of_a_presentation_with_an_edited_credential_presentation(presentation: Dict[str, Any], edit_the_document: Any) -> Dict[str, Any]:
  import copy
  clone = copy.deepcopy(presentation)
  document = json.loads(clone["credential_presentation_text"])
  edit_the_document(document)
  clone["credential_presentation_text"] = json.dumps(document)
  return clone


def run_the_wallet_and_expect_this_refusal(world: Any, expected_reason: str, description: str, **replacements_of_the_arguments: Any) -> None:
  """The honest wallet with the arguments of the world, some of them replaced: it must refuse with exactly this reason code (and nothing but a refusal may come out)."""
  fresh = make_a_verifier(world).issue_a_fresh_challenge_for_one_request()
  arguments: Dict[str, Any] = dict(
    requirement=world.requirement, issuer_public_records=[world.record_of_the_insurer_before_the_revocation, world.record_of_the_foreign_insurer], credential_texts_of_the_wallet=[world.good_credential],
    link_secret_text=world.link_secret_of_the_wallet, fresh_challenge_wire_text_of_the_verifier=fresh, form_of_the_agent_presentation="scoped-nickname", verifier_origin=VERIFIER_ORIGIN,
    **anoncreds_helpers.make_the_arguments_of_an_agent(world.agents_world, anoncreds_helpers.POSITION_OF_THE_AGENT_OF_THE_WALLET))
  arguments.update(replacements_of_the_arguments)
  _STATE.setdefault("descriptions_of_the_wallet_refusals_expected_by_check_8", []).append(description)
  try:
    R9.create_a_hidden_qualification_presentation(**arguments)
  except R9.HiddenQualificationRefused as problem:
    require_that(problem.reason_code == expected_reason, f"{description}: the wallet's reason code", f"expected {expected_reason}, got {problem.reason_code}")
    return
  raise AssertionError(f"{description}: the wallet made a presentation but must refuse with {expected_reason}")


def run_check_8_every_limit_inside_and_outside_and_every_refusal_of_a_malformed_input(evidence: Dict[str, Any]) -> None:
  print_check_banner(8, "every limit inside and outside, and the refusal of every malformed input: the requirement, the issuer records, the texts, the claims, the inputs of the wallet")
  import copy
  world = get_the_world()
  record = world.record_of_the_insurer_before_the_revocation
  foreign_record = world.record_of_the_foreign_insurer
  good_slot = world.requirement.slots[0]
  today_number = oracle_number_of_a_day(NOW)
  counts: Dict[str, int] = {}
  _STATE["descriptions_of_the_wallet_refusals_expected_by_check_8"] = []

  # ---- A. the requirement: each limit one step inside (accepted) and one step outside (refused), and each kind of damage (a wrong type, a line end after a name) refused with its own code
  def requirement_of(slots: Any, maximum_age: Any = 86400) -> Any:
    return R9.QualificationRequirement(slots, maximum_age)

  def slot_with(**changes: Any) -> Any:
    return good_slot._replace(**changes)

  def distinct_slots(count: int) -> Tuple[Any, ...]:
    return tuple(slot_with(slot_name=f"slot-{position}", trusted_credential_definition_identifiers=(f"id-{position}",)) for position in range(count))

  def thresholds(*pairs: Any) -> Dict[str, Any]:
    return {"minimum_integer_value_for_each_attribute": tuple(pairs)}

  accepted_requirements = [
    ("the requirement of the world", world.requirement),
    ("four slots, the most that a requirement may have", requirement_of(distinct_slots(4))),
    ("a maximum age of one second", requirement_of((good_slot,), 1)),
    ("a maximum age of exactly one year", requirement_of((good_slot,), 365 * 86400)),
    ("a slot name of 40 characters", requirement_of((slot_with(slot_name="a" + "b" * 39),))),
    ("a slot name with digits and hyphens", requirement_of((slot_with(slot_name="a-1-b"),))),
    ("an identifier of exactly 300 characters", requirement_of((slot_with(trusted_credential_definition_identifiers=("i" * 300,)),))),
    ("two distinct identifiers in one slot", requirement_of((slot_with(trusted_credential_definition_identifiers=("id-1", "id-2")),))),
    ("a threshold of zero", requirement_of((slot_with(**thresholds(("coverage_amount", 0))),))),
    ("a threshold of exactly 2^31 - 1", requirement_of((slot_with(**thresholds(("coverage_amount", 2147483647))),))),
    ("an attribute name of 40 characters", requirement_of((slot_with(**thresholds(("a" + "b" * 39, 5))),))),
    ("an attribute name with digits and underscores", requirement_of((slot_with(**thresholds(("a_1_b", 5))),))),
    ("an expiry date and no threshold", requirement_of((slot_with(**thresholds()),))),
    ("a threshold and no expiry date", requirement_of((slot_with(attribute_name_of_the_expiry_date=None),))),
    ("no non-revocation proof", requirement_of((slot_with(requires_non_revocation_proof=False),)))]
  for description, requirement in accepted_requirements:
    try:
      R9.check_the_qualification_requirement_or_refuse(requirement)
    except R9.HiddenQualificationRefused as problem:
      raise AssertionError(f"{description}: a good requirement was refused ({problem.reason_code}: {problem.safe_message})") from problem
  counts["requirements_accepted"] = len(accepted_requirements)
  refused_requirements = [
    ("the slots in a list, not a tuple", requirement_of([good_slot])),
    ("a maximum age of one year and one second", requirement_of((good_slot,), 365 * 86400 + 1)),
    ("a negative maximum age", requirement_of((good_slot,), -1)),
    ("a maximum age that is True", requirement_of((good_slot,), True)),
    ("a maximum age that is a decimal number", requirement_of((good_slot,), 86400.0)),
    ("a maximum age that is a text", requirement_of((good_slot,), "86400")),
    ("a slot that is a plain tuple", requirement_of((("insurance",),))),
    ("a slot name that is not a text", requirement_of((slot_with(slot_name=7),))),
    ("a slot name with a line end after it", requirement_of((slot_with(slot_name="insurance\n"),))),
    ("a slot name of 41 characters", requirement_of((slot_with(slot_name="a" + "b" * 40),))),
    ("a slot name that begins with a digit", requirement_of((slot_with(slot_name="1insurance"),))),
    ("a slot name that begins with a hyphen", requirement_of((slot_with(slot_name="-insurance"),))),
    ("an empty slot name", requirement_of((slot_with(slot_name=""),))),
    ("the identifiers in a list, not a tuple", requirement_of((slot_with(trusted_credential_definition_identifiers=["id-1"]),))),
    ("one identifier twice in one slot", requirement_of((slot_with(trusted_credential_definition_identifiers=("id-1", "id-1")),))),
    ("an empty identifier", requirement_of((slot_with(trusted_credential_definition_identifiers=("",)),))),
    ("an identifier of 301 characters", requirement_of((slot_with(trusted_credential_definition_identifiers=("i" * 301,)),))),
    ("an identifier that is not a text", requirement_of((slot_with(trusted_credential_definition_identifiers=(7,)),))),
    ("a threshold pair in a list, not a tuple", requirement_of((slot_with(**thresholds(["coverage_amount", 5])),))),
    ("a threshold pair of three", requirement_of((slot_with(**thresholds(("coverage_amount", 5, 6))),))),
    ("a threshold attribute name that is not a text", requirement_of((slot_with(**thresholds((7, 5))),))),
    ("a threshold attribute name with a line end after it", requirement_of((slot_with(**thresholds(("coverage_amount\n", 5))),))),
    ("a threshold that is True", requirement_of((slot_with(**thresholds(("coverage_amount", True))),))),
    ("a threshold that is a decimal number", requirement_of((slot_with(**thresholds(("coverage_amount", 5.0))),))),
    ("a threshold that is a text", requirement_of((slot_with(**thresholds(("coverage_amount", "5"))),))),
    ("an expiry attribute name that is not a text", requirement_of((slot_with(attribute_name_of_the_expiry_date=7),))),
    ("an expiry attribute name with a capital", requirement_of((slot_with(attribute_name_of_the_expiry_date="Valid_until"),))),
    ("an expiry attribute name with a line end after it", requirement_of((slot_with(attribute_name_of_the_expiry_date="valid_until\n"),))),
    ("a non-revocation flag that is the number 1", requirement_of((slot_with(requires_non_revocation_proof=1),))),
    ("a non-revocation flag that is a text", requirement_of((slot_with(requires_non_revocation_proof="yes"),)))]
  for description, requirement in refused_requirements:
    try:
      R9.check_the_qualification_requirement_or_refuse(requirement)
    except R9.HiddenQualificationRefused as problem:
      require_that(problem.reason_code == "requirement_malformed", f"{description}: the reason code", problem.reason_code)
    else:
      raise AssertionError(f"{description}: a malformed requirement was accepted")
  counts["requirements_refused"] = len(refused_requirements)

  # ---- B. the issuer records: the verifier's function and the module's own request-making function refuse the same records with the same code; the wallet too
  honest_r1, fresh_r1, _verdict_r1 = get_the_honest_presentation("scoped-nickname")
  records_cases = [
    ("a list with something that is not a record in it", [record, "not a record"], "issuer_records_malformed"),
    ("the same record twice", [record, record, foreign_record], "issuer_records_malformed"),
    ("no record for the trusted definition", [foreign_record], "requirement_does_not_fit_the_issuer_records"),
    ("a record without a status list", [record._replace(revocation_status_list_text=None), foreign_record], "requirement_does_not_fit_the_issuer_records"),
    ("a record without a registry identifier", [record._replace(revocation_registry_definition_identifier=None), foreign_record], "requirement_does_not_fit_the_issuer_records")]
  for description, records, expected_reason in records_cases:
    verdict = verify_with_the_function_api(world, honest_r1, fresh_r1, records=records)
    require_that(not verdict.is_accepted and verdict.reason_code == expected_reason, f"{description}: the verdict of the verifier's function", f"expected {expected_reason}, got {verdict}")
    try:
      R9.make_the_presentation_request_body_of_the_relying_party(requirement=world.requirement, issuer_public_records=records, today_number=today_number, library=world.library)
    except R9.HiddenQualificationRefused as problem:
      require_that(problem.reason_code == expected_reason, f"{description}: the reason code of the request-making function", problem.reason_code)
    else:
      raise AssertionError(f"{description}: the request-making function made a request from records that do not fit")
  # a slot that does not ask for non-revocation needs no registry, but each trusted definition of it still needs its issuer record. (With the one slot of the world, which asks for non-revocation, the refusal of
  # a missing record and the refusal of a missing registry have one code and cannot be told apart: the mutation calibration of this gate on 2026-12-17 found that the first loop of the request-making
  # function could be dropped without a sign.) The control: with the record present the same requirement makes its request.
  requirement_without_non_revocation = requirement_of((slot_with(requires_non_revocation_proof=False),))
  verdict = verify_with_the_function_api(world, honest_r1, fresh_r1, records=[foreign_record], requirement=requirement_without_non_revocation)
  require_that(not verdict.is_accepted and verdict.reason_code == "requirement_does_not_fit_the_issuer_records", "a slot without non-revocation and no record for its trusted definition: the verdict of the verifier's function", str(verdict))
  try:
    R9.make_the_presentation_request_body_of_the_relying_party(requirement=requirement_without_non_revocation, issuer_public_records=[foreign_record], today_number=today_number, library=world.library)
  except R9.HiddenQualificationRefused as problem:
    require_that(problem.reason_code == "requirement_does_not_fit_the_issuer_records", "a slot without non-revocation and no record for its trusted definition: the reason code of the request-making function", problem.reason_code)
  else:
    raise AssertionError("a slot without non-revocation and no record for its trusted definition: the request-making function made a request from records that do not fit")
  R9.make_the_presentation_request_body_of_the_relying_party(requirement=requirement_without_non_revocation, issuer_public_records=[record, foreign_record], today_number=today_number, library=world.library)
  counts["issuer_records_cases"] = len(records_cases) + 1
  run_the_wallet_and_expect_this_refusal(world, "issuer_records_malformed", "the wallet with a list that holds something that is not a record", issuer_public_records=[record, "not a record"])
  run_the_wallet_and_expect_this_refusal(world, "requirement_does_not_fit_the_issuer_records", "the wallet with records that lack the definition of its own credential", issuer_public_records=[foreign_record])
  # a record that carries a registry text without its identifier (or the reverse) is only an unused record to a verifier that does not need it: it is left out of the documents that go to the library
  odd_record = foreign_record._replace(revocation_registry_definition_text=None)
  verdict_with_an_odd_record = verify_with_the_function_api(world, honest_r1, fresh_r1, records=[record, odd_record])
  require_that(verdict_with_an_odd_record.is_accepted, "a record whose registry definition text is missing is left out of the documents of the library and the presentation is still accepted", str(verdict_with_an_odd_record))

  # ---- C. the texts of a presentation: the limits are in OCTETS (a text of 20,001 two-octet characters is too long), each one step inside and one step outside
  size_cases = [
    ("an empty request text", {"request_answered_text": ""}, "presentation_malformed"),
    ("a request text that is not a text", {"request_answered_text": None}, "presentation_malformed"),
    ("a request text of exactly 40000 octets (it is not the verifier's request)", {"request_answered_text": "x" * 40000}, "request_answered_is_not_the_one_made_by_this_verifier"),
    ("a request text of 40001 octets", {"request_answered_text": "x" * 40001}, "presentation_malformed"),
    ("a request text of 40000 octets in 20000 characters", {"request_answered_text": "\u00e9" * 20000}, "request_answered_is_not_the_one_made_by_this_verifier"),
    ("a request text of 40002 octets in 20001 characters", {"request_answered_text": "\u00e9" * 20001}, "presentation_malformed"),
    ("an empty credential presentation", {"credential_presentation_text": ""}, "presentation_malformed"),
    ("a credential presentation of exactly 400000 octets", {"credential_presentation_text": "x" * 400000}, "credential_presentation_malformed"),
    ("a credential presentation of 400001 octets", {"credential_presentation_text": "x" * 400001}, "presentation_malformed"),
    ("a credential presentation of 400000 octets in 200000 characters", {"credential_presentation_text": "\u00e9" * 200000}, "credential_presentation_malformed"),
    ("a credential presentation of 400002 octets in 200001 characters", {"credential_presentation_text": "\u00e9" * 200001}, "presentation_malformed")]
  for description, other_fields, expected_reason in size_cases:
    verdict = verify_with_the_function_api(world, make_a_copy_of_a_presentation_with_other_fields(honest_r1, **other_fields), fresh_r1)
    require_that(not verdict.is_accepted and verdict.reason_code == expected_reason, f"{description}: the verdict", f"expected {expected_reason}, got {verdict}")
  counts["size_cases"] = len(size_cases)

  # ---- D. what the credential presentation claims: a self-attested or an unrevealed attribute nobody asked for; a proof of non-revocation where none was asked
  def add_a_self_attested_attribute(document: Dict[str, Any]) -> None:
    document["requested_proof"]["self_attested_attrs"]["x"] = "1"

  def add_an_unrevealed_attribute(document: Dict[str, Any]) -> None:
    document["requested_proof"]["unrevealed_attrs"]["x"] = {"sub_proof_index": 0}

  claims_that_nobody_asked_for = (("a self-attested attribute that nobody asked for", add_a_self_attested_attribute), ("an unrevealed attribute that nobody asked for", add_an_unrevealed_attribute))
  for description, edit in claims_that_nobody_asked_for:
    verdict = verify_with_the_function_api(world, make_a_copy_of_a_presentation_with_an_edited_credential_presentation(honest_r1, edit), fresh_r1)
    require_that(not verdict.is_accepted and verdict.reason_code == "credential_presentation_claims_more_than_asked", f"{description}: the verdict", str(verdict))
  requirement_without_revocation = requirement_of((slot_with(requires_non_revocation_proof=False),))
  verifier_without_revocation = make_a_verifier(world, requirement=requirement_without_revocation)
  presentation_without_revocation, fresh_without_revocation = make_an_honest_presentation(world, verifier_without_revocation, "scoped-nickname")
  control = verify_with_the_function_api(world, presentation_without_revocation, fresh_without_revocation, requirement=requirement_without_revocation)
  require_that(control.is_accepted, "the control: a presentation for a requirement without a non-revocation proof is accepted", str(control))
  identifier_without_revocation = json.loads(presentation_without_revocation["credential_presentation_text"])["identifiers"][0]
  require_that(identifier_without_revocation.get("rev_reg_id") == record.revocation_registry_definition_identifier and identifier_without_revocation.get("timestamp") is None,
               "the control: the linked library names the registry of a credential that has one even where no non-revocation proof is made, and gives it no timestamp (so the verifier must accept that)",
               str(identifier_without_revocation))

  def add_a_timestamp(document: Dict[str, Any]) -> None:
    document["identifiers"][0]["timestamp"] = 5

  revocation_shown_where_none_was_asked = (("a timestamp shown where no non-revocation proof was asked", add_a_timestamp),)
  for description, edit in revocation_shown_where_none_was_asked:
    verdict = verify_with_the_function_api(world, make_a_copy_of_a_presentation_with_an_edited_credential_presentation(presentation_without_revocation, edit), fresh_without_revocation,
                                           requirement=requirement_without_revocation)
    require_that(not verdict.is_accepted and verdict.reason_code == "credential_presentation_does_not_answer_the_request", f"{description}: the verdict", str(verdict))
  counts["claims_cases"] = len(claims_that_nobody_asked_for) + len(revocation_shown_where_none_was_asked)

  # ---- E. naming the difference between the request answered and the request made: each kind of difference gets its own word and no damaged answer makes the function fail
  own_request_text = R9.make_the_presentation_request_text_with_its_nonce(
    requirement=world.requirement, issuer_public_records=[record, foreign_record], today_number=today_number, fresh_challenge_wire_text=fresh_r1,
    claimed_nickname_wire_text=honest_r1["claimed_nickname_wire_text"], library=world.library)
  own_request = json.loads(own_request_text)
  coverage_referent = "insurance__coverage_amount__at_least"

  def difference_after(edit: Any) -> str:
    answered = copy.deepcopy(own_request)
    edit(answered)
    return R9.name_the_difference_between_the_request_answered_and_the_request_made(json.dumps(answered), own_request_text)

  def change_the_nonce(answered: Dict[str, Any]) -> None:
    answered["nonce"] = "1"

  def change_the_restrictions(answered: Dict[str, Any]) -> None:
    answered["requested_predicates"][coverage_referent]["restrictions"] = [{"cred_def_id": "another"}]

  def remove_the_restrictions(answered: Dict[str, Any]) -> None:
    answered["requested_predicates"][coverage_referent].pop("restrictions")

  def change_the_restrictions_and_the_nonce(answered: Dict[str, Any]) -> None:
    change_the_restrictions(answered)
    change_the_nonce(answered)

  def make_an_entry_a_text(answered: Dict[str, Any]) -> None:
    answered["requested_predicates"][coverage_referent] = "not an object"

  def leave_an_entry_out(answered: Dict[str, Any]) -> None:
    answered["requested_predicates"].pop(coverage_referent)

  def make_the_predicates_a_list(answered: Dict[str, Any]) -> None:
    answered["requested_predicates"] = []

  def change_a_value(answered: Dict[str, Any]) -> None:
    answered["requested_predicates"][coverage_referent]["p_value"] = 1

  other_request = "request_answered_is_not_the_one_made_by_this_verifier"
  differences_in_the_parts_of_a_request = (
    ("only the nonce differs", change_the_nonce, "request_nonce_does_not_match_the_challenge_and_nickname"),
    ("the restrictions of a predicate differ", change_the_restrictions, "request_restrictions_changed_by_the_presenter"),
    ("the restrictions of a predicate were removed", remove_the_restrictions, "request_restrictions_changed_by_the_presenter"),
    ("the restrictions and the nonce differ", change_the_restrictions_and_the_nonce, "request_restrictions_changed_by_the_presenter"),
    ("a predicate entry is a text", make_an_entry_a_text, other_request), ("a predicate entry is left out", leave_an_entry_out, other_request),
    ("the predicates are a list", make_the_predicates_a_list, other_request), ("a value differs and the restrictions are the same", change_a_value, other_request))
  for description, edit, expected_reason in differences_in_the_parts_of_a_request:
    word_for_the_difference = difference_after(edit)
    require_that(word_for_the_difference == expected_reason, f"{description}: the word for the difference", f"expected {expected_reason}, got {word_for_the_difference}")
  answers_that_are_not_requests = (("an answer that is not JSON", "this is not JSON"), ("an answer that is a JSON list", "[1, 2]"), ("an answer that is a JSON text", "\"text\""))
  for description, answered_text in answers_that_are_not_requests:
    require_that(R9.name_the_difference_between_the_request_answered_and_the_request_made(answered_text, own_request_text) == other_request, f"{description}: the word for the difference")
  counts["difference_cases"] = len(differences_in_the_parts_of_a_request) + len(answers_that_are_not_requests)

  # ---- F. the inputs of the honest wallet
  agent_arguments_of_the_wallet = anoncreds_helpers.make_the_arguments_of_an_agent(world.agents_world, anoncreds_helpers.POSITION_OF_THE_AGENT_OF_THE_WALLET)
  for description, bad_challenge in (("a fresh challenge that is not a challenge", "not a challenge"), ("a fresh challenge that is too short", "0x12"), ("a fresh challenge that is not a text", None)):
    run_the_wallet_and_expect_this_refusal(world, "fresh_challenge_malformed", description, fresh_challenge_wire_text_of_the_verifier=bad_challenge)
  run_the_wallet_and_expect_this_refusal(world, "form_unknown", "the wallet with an unknown form of the agent presentation", form_of_the_agent_presentation="mystery")
  try:
    R9.assemble_a_hidden_qualification_presentation(
      form_of_the_agent_presentation="mystery", claimed_nickname_wire_text=None, request_answered_text="a request", credential_presentation_text="a credential presentation", fresh_challenge_wire_text=fresh_r1,
      verifier_origin=VERIFIER_ORIGIN, nickname_period=NICKNAME_PERIOD, **agent_arguments_of_the_wallet)
  except R9.HiddenQualificationRefused as problem:
    require_that(problem.reason_code == "form_unknown", "the function that ties a credential presentation to an agent refuses an unknown form", problem.reason_code)
  else:
    raise AssertionError("the function that ties a credential presentation to an agent made a presentation in an unknown form")
  # an attribute that the credential does not have or that is not a whole number (the wallet reads it before it proves anything)
  for description, changes in (("a threshold on an attribute that the credential does not have", thresholds(("no_such_attribute", 5))),
                               ("a threshold on an attribute that is not a whole number", thresholds(("license_number", 5))),
                               ("an expiry date that the credential does not have", {"attribute_name_of_the_expiry_date": "no_such_attribute"}),
                               ("an expiry date that is not a whole number", {"attribute_name_of_the_expiry_date": "license_number"})):
    run_the_wallet_and_expect_this_refusal(world, "credential_attribute_unusable", description, requirement=requirement_of((slot_with(**changes),)))

  class LibraryThatReadsACredentialWithoutItsRegistryIdentifier(ADAPTER.AnonCredsVersion_0_2_3_CredentialLibrary):
    """A test double of ONE read-only method: the credential seems to have no registry (the other two conditions of the wallet's test are false)."""

    def read_the_facts_of_a_credential(self, credential_text: str) -> Any:
      return super().read_the_facts_of_a_credential(credential_text)._replace(revocation_registry_identifier=None)

  class LibraryThatReadsACredentialWithoutItsRegistryIndex(ADAPTER.AnonCredsVersion_0_2_3_CredentialLibrary):
    """A test double of ONE read-only method: the credential seems to have no index in its registry."""

    def read_the_facts_of_a_credential(self, credential_text: str) -> Any:
      return super().read_the_facts_of_a_credential(credential_text)._replace(revocation_registry_index=None)

  class LibraryThatRefusesToMakeACredentialPresentation(ADAPTER.AnonCredsVersion_0_2_3_CredentialLibrary):
    """A test double of ONE method: the library refuses with a reason code that is not the one of an unsatisfiable predicate."""

    def create_a_credential_presentation(self, **arguments: Any) -> str:
      raise ADAPTER.CredentialLibraryRefused("credential_library_refused", "this test double refuses")

  run_the_wallet_and_expect_this_refusal(world, "credential_has_no_revocation_registry", "a credential that seems to have no registry identifier", credential_library=LibraryThatReadsACredentialWithoutItsRegistryIdentifier())
  run_the_wallet_and_expect_this_refusal(world, "credential_has_no_revocation_registry", "a credential that seems to have no registry index", credential_library=LibraryThatReadsACredentialWithoutItsRegistryIndex())
  run_the_wallet_and_expect_this_refusal(world, "credential_has_no_revocation_registry", "an issuer record without a status list", issuer_public_records=[record._replace(revocation_status_list_text=None), foreign_record])
  run_the_wallet_and_expect_this_refusal(world, "credential_library_refused", "a library that refuses to make the credential presentation: its reason code is passed on", credential_library=LibraryThatRefusesToMakeACredentialPresentation())
  # cheap checks first: an unknown form is refused BEFORE the library is asked for a credential presentation (the library double of the row above would refuse with another code), and the assembly
  # of the presentation has a refusal of its own for the same word that a wallet never reaches (the mutation calibration of 2026-12-17 saw that the first one could be dropped without a sign)
  run_the_wallet_and_expect_this_refusal(world, "form_unknown", "an unknown form is refused before the library is asked for a credential presentation", form_of_the_agent_presentation="nonsense",
                                         credential_library=LibraryThatRefusesToMakeACredentialPresentation())
  # the same for a value below the threshold: the library would refuse to prove it too, and the wallet turns that refusal into the same code (check 3 shows it with a blind wallet), so only the ORDER
  # tells the wallet's own check from the library's: the double refuses with another code, and the wallet's own check must come first (the mutation calibration found the check could be dropped without a sign)
  run_the_wallet_and_expect_this_refusal(world, "qualification_not_met", "a value below the threshold is refused before the library is asked for a credential presentation",
                                         requirement=requirement_of((slot_with(**thresholds(("coverage_amount", 9000000))),)), credential_library=LibraryThatRefusesToMakeACredentialPresentation())

  class LibraryThatRefusesToVerifyACredentialPresentation(ADAPTER.AnonCredsVersion_0_2_3_CredentialLibrary):
    """A test double of ONE method: the library refuses (it raises) while it verifies, as it does for a proof that it cannot read to the end; the verifier cannot tell that from a proof that is not valid."""

    def verify_a_credential_presentation(self, **arguments: Any) -> bool:
      raise ADAPTER.CredentialLibraryRefused("credential_library_refused", "this test double refuses")

  verdict = verify_with_the_function_api(world, honest_r1, fresh_r1, credential_library=LibraryThatRefusesToVerifyACredentialPresentation())
  require_that(not verdict.is_accepted and verdict.reason_code == "credential_proof_invalid" and verdict.agent_nickname_wire_text is None,
               "a library that refuses while it verifies the credential presentation: the verdict is `credential_proof_invalid`", str(verdict))
  not_listed_secret = phase7_helpers.derive_the_test_secrets_of_a_group_of_people("phase7-r9-not-on-the-list", 1)[0]
  run_the_wallet_and_expect_this_refusal(world, "entry_not_on_the_list", "an agent whose secret is not on the list: the reason code of R1 is passed on",
                                         **{**agent_arguments_of_the_wallet, "secret_scalar": not_listed_secret})

  # ---- G. the three limits of a wallet and a verifier at once: a value equal to the threshold, an expiry date equal to today, a status list exactly as old as the maximum age: ACCEPTED (a real
  # presentation, a real verification); one step beyond each of them is refused, by the wallet and (the age) by the verifier
  age_of_the_status_list_in_seconds = NOW - world.library.read_the_timestamp_of_a_status_list(record.revocation_status_list_text)
  require_that(age_of_the_status_list_in_seconds == 600, "the status list of the world is 600 seconds old at the gate clock", str(age_of_the_status_list_in_seconds))
  attributes_on_the_limit = {"coverage_amount": anoncreds_helpers.COVERAGE_AMOUNT_OF_THE_GOOD_CREDENTIAL, "valid_until": str(today_number), "license_number": "LIC-LIMIT-1"}
  credential_on_the_limits = anoncreds_helpers.issue_a_credential_directly_to_a_wallet(world.library, world.insurer, world.link_secret_of_the_wallet, attributes_on_the_limit, "entropy-on-the-limits")
  credential_that_expired_yesterday = anoncreds_helpers.issue_a_credential_directly_to_a_wallet(
    world.library, world.insurer, world.link_secret_of_the_wallet, {**attributes_on_the_limit, "valid_until": str(today_number - 1), "license_number": "LIC-LIMIT-2"}, "entropy-expired-yesterday")
  coverage_of_the_credential = int(anoncreds_helpers.COVERAGE_AMOUNT_OF_THE_GOOD_CREDENTIAL)
  requirement_on_the_limits = requirement_of((slot_with(**thresholds(("coverage_amount", coverage_of_the_credential))),), age_of_the_status_list_in_seconds)
  verifier_on_the_limits = make_a_verifier(world, requirement=requirement_on_the_limits)
  presentation_on_the_limits, fresh_on_the_limits = make_an_honest_presentation(world, verifier_on_the_limits, "scoped-nickname", credentials=[credential_on_the_limits])
  verdict_on_the_limits = verify_with_the_function_api(world, presentation_on_the_limits, fresh_on_the_limits, requirement=requirement_on_the_limits)
  require_that(verdict_on_the_limits.is_accepted, "a value equal to the threshold, an expiry date equal to today and a status list exactly as old as the maximum age: accepted", str(verdict_on_the_limits))
  requirement_one_second_too_young = requirement_of(requirement_on_the_limits.slots, age_of_the_status_list_in_seconds - 1)
  verdict_too_old = verify_with_the_function_api(world, presentation_on_the_limits, fresh_on_the_limits, requirement=requirement_one_second_too_young)
  require_that(not verdict_too_old.is_accepted and verdict_too_old.reason_code == "status_list_too_old", "the same presentation, a maximum age one second shorter: refused by the verifier", str(verdict_too_old))
  run_the_wallet_and_expect_this_refusal(world, "status_list_too_old", "a status list one second older than the maximum age", requirement=requirement_one_second_too_young, credential_texts_of_the_wallet=[credential_on_the_limits])
  run_the_wallet_and_expect_this_refusal(world, "qualification_not_met", "a threshold one above the value", credential_texts_of_the_wallet=[credential_on_the_limits],
                                         requirement=requirement_of((slot_with(**thresholds(("coverage_amount", coverage_of_the_credential + 1))),)))
  run_the_wallet_and_expect_this_refusal(world, "credential_expired", "a credential that expired yesterday", credential_texts_of_the_wallet=[credential_that_expired_yesterday])
  counts["wallet_refusals_expected"] = len(_STATE["descriptions_of_the_wallet_refusals_expected_by_check_8"])

  evidence["check_8"] = {**counts, "age_of_the_status_list_in_seconds": age_of_the_status_list_in_seconds}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 9

def expect_a_library_refusal(call: Any, expected_reason: str, description: str, words_that_the_message_must_contain: Tuple[str, ...] = ()) -> None:
  """`call` must raise the refusal of the adapter (and nothing else) with exactly this reason code and a message that holds these words."""
  _STATE.setdefault("descriptions_of_the_refusals_expected_by_check_9", []).append(description)
  try:
    call()
  except ADAPTER.CredentialLibraryRefused as problem:
    require_that(problem.reason_code == expected_reason, f"{description}: the reason code", f"expected {expected_reason}, got {problem.reason_code} ({problem.safe_message})")
    for word in words_that_the_message_must_contain:
      require_that(word in problem.safe_message, f"{description}: the message says what is wrong", f"{word!r} is not in {problem.safe_message!r}")
    return
  raise AssertionError(f"{description}: nothing was refused (expected {expected_reason})")


# The source of a process that makes test issuers with malformed arguments one after the other. The linked library is native code (Rust): handed a Python number where it expects a text, it does not
# raise, it ABORTS THE WHOLE PROCESS with a segmentation fault (measured 2026-12-17 with `Schema.create(name, "1.0", 5, ...)` of anoncreds 0.2.3, return code 139). The refusal of the adapter is the only
# thing that stands between such an argument and the library, so a row for it must be able to see the death of a process: the mutation calibration of this gate found that a mutant that dropped the
# refusal ended the process of the gate without a verdict ("could_not_run"). The rows run here, in a process of their own, which may die; the gate then fails with the row that was running and the
# signal. The process prints `ROW k` before row k and `RESULT k {json}` after it.
SOURCE_OF_A_PROCESS_THAT_MAY_DIE_WHEN_A_MALFORMED_ARGUMENT_OF_A_TEST_ISSUER_REACHES_THE_NATIVE_LIBRARY = r'''
import json
import sys

sys.path.insert(0, sys.argv[1] + "/python")
sys.path.insert(0, sys.argv[1] + "/tools")
import phase7_anoncreds_gate_helpers as anoncreds_helpers

ADAPTER = anoncreds_helpers.CREDENTIAL_LIBRARY_MODULE
tails_directory = ADAPTER.make_a_temporary_tails_directory_for_tests_and_demonstrations()
for row_index, changes in enumerate(json.loads(sys.argv[2])):
  print(f"ROW {row_index}", flush=True)
  arguments = dict(issuer_identifier="did:example:check9", schema_name="check9", attribute_names=["a"], supports_revocation=True, maximum_number_of_credentials=3,
                   tails_directory_path=tails_directory.name, status_list_timestamp=100)
  arguments.update(changes)
  try:
    ADAPTER.AnonCredsIssuerForTestsAndDemonstrations(**arguments)
    outcome = {"reason_code": None}
  except ADAPTER.CredentialLibraryRefused as problem:
    outcome = {"reason_code": problem.reason_code, "safe_message": problem.safe_message}
  print(f"RESULT {row_index} " + json.dumps(outcome), flush=True)
'''


def expect_these_test_issuers_to_be_refused_by_a_process_that_may_die(rows: Tuple[Tuple[str, Dict[str, Any]], ...], expected_reason: str) -> None:
  """Each row is (description, changes to the arguments of a good test issuer; the values must be JSON). Each must be refused by the adapter with `expected_reason`, and the process must live on."""
  for description, _ in rows:
    _STATE.setdefault("descriptions_of_the_refusals_expected_by_check_9", []).append(description)
  finished = subprocess.run([sys.executable, "-u", "-c", SOURCE_OF_A_PROCESS_THAT_MAY_DIE_WHEN_A_MALFORMED_ARGUMENT_OF_A_TEST_ISSUER_REACHES_THE_NATIVE_LIBRARY, str(PROJECT_ROOT),
                             json.dumps([changes for _, changes in rows])], capture_output=True, text=True, errors="replace", timeout=900)
  started_rows = [int(line.split()[1]) for line in finished.stdout.splitlines() if line.startswith("ROW ")]
  results_by_row = {int(line.split()[1]): json.loads(line.split(" ", 2)[2]) for line in finished.stdout.splitlines() if line.startswith("RESULT ")}
  if finished.returncode != 0:
    row_that_was_running = rows[started_rows[-1]][0] if started_rows else "(no row had started: the process could not even load the adapter)"
    raise AssertionError(f"{row_that_was_running}: the process that held the linked library ended with the return code {finished.returncode} (a negative number or 128 plus a number is a signal) before the adapter had "
                         f"refused the malformed argument; the end of its error output: {finished.stderr[-600:]!r}")
  for row_index, (description, _) in enumerate(rows):
    require_that(row_index in results_by_row, f"{description}: the process answered the row", finished.stdout[-300:])
    outcome = results_by_row[row_index]
    require_that(outcome["reason_code"] == expected_reason, f"{description}: the reason code", f"expected {expected_reason}, got {outcome['reason_code']} ({outcome.get('safe_message')})")


def run_check_9_the_adapter_of_the_linked_library_every_reading_and_every_refusal(evidence: Dict[str, Any]) -> None:
  print_check_banner(9, "the adapter of the linked library: the bare interface, the library missing, every reader and every refusal, the claims of a presentation, the test issuer")
  import copy
  library = ADAPTER.AnonCredsVersion_0_2_3_CredentialLibrary()
  _STATE["descriptions_of_the_refusals_expected_by_check_9"] = []
  counts: Dict[str, int] = {}
  refusals_counted_so_far = [0]

  def count_the_refusals_of_the_section_that_ends_here(name_of_the_count: str) -> None:
    refusals_now = len(_STATE["descriptions_of_the_refusals_expected_by_check_9"])
    counts[name_of_the_count] = refusals_now - refusals_counted_so_far[0]
    refusals_counted_so_far[0] = refusals_now

  tails_directory = ADAPTER.make_a_temporary_tails_directory_for_tests_and_demonstrations()

  def make_an_issuer(**changes: Any) -> Any:
    arguments: Dict[str, Any] = dict(issuer_identifier="did:example:check9", schema_name="check9", attribute_names=["a"], supports_revocation=True, maximum_number_of_credentials=3,
                                     tails_directory_path=tails_directory.name, status_list_timestamp=100)
    arguments.update(changes)
    return ADAPTER.AnonCredsIssuerForTestsAndDemonstrations(**arguments)

  # ---- A. the bare interface: every method of it refuses to work, and the table names every public method (a method added to the interface needs a row here)
  bare = ADAPTER.CredentialLibraryInterfaceOfThisRepository()
  calls_of_the_bare_interface = {
    "name_and_version_of_the_linked_library": lambda: bare.name_and_version_of_the_linked_library(),
    "create_a_link_secret": lambda: bare.create_a_link_secret(),
    "create_a_credential_request": lambda: bare.create_a_credential_request(credential_definition_text="", link_secret_text="", link_secret_name_text="", credential_offer_text="", entropy_text=""),
    "process_an_issued_credential": lambda: bare.process_an_issued_credential(credential_text="", credential_request_metadata_text="", link_secret_text="", credential_definition_text="",
                                                                              revocation_registry_definition_text=None),
    "read_the_facts_of_a_credential": lambda: bare.read_the_facts_of_a_credential(""),
    "read_the_timestamp_of_a_status_list": lambda: bare.read_the_timestamp_of_a_status_list(""),
    "read_whether_a_registry_index_is_revoked_in_a_status_list": lambda: bare.read_whether_a_registry_index_is_revoked_in_a_status_list("", 0),
    "read_the_tails_file_path_of_a_registry_definition": lambda: bare.read_the_tails_file_path_of_a_registry_definition(""),
    "read_the_nonce_of_a_credential_offer": lambda: bare.read_the_nonce_of_a_credential_offer(""),
    "create_a_credential_presentation": lambda: bare.create_a_credential_presentation(presentation_request_text="", credentials_to_present=[], link_secret_text="", schemas_by_identifier_text={},
                                                                                      credential_definitions_by_identifier_text={}),
    "verify_a_credential_presentation": lambda: bare.verify_a_credential_presentation(presentation_text="", presentation_request_text="", schemas_by_identifier_text={},
                                                                                      credential_definitions_by_identifier_text={}, revocation_registry_definitions_by_identifier_text={},
                                                                                      revocation_status_list_texts=[]),
    "list_what_a_credential_presentation_claims": lambda: bare.list_what_a_credential_presentation_claims("")}
  public_method_names = sorted(name for name in dir(ADAPTER.CredentialLibraryInterfaceOfThisRepository) if not name.startswith("_"))
  require_that(sorted(calls_of_the_bare_interface) == public_method_names, "the table of the bare interface names every public method of the interface and nothing else", str(public_method_names))
  for method_name, call_of_the_bare_method in calls_of_the_bare_interface.items():
    try:
      call_of_the_bare_method()
    except NotImplementedError:
      continue
    raise AssertionError(f"the method {method_name} of the bare interface did not raise NotImplementedError")
  counts["methods_of_the_bare_interface"] = len(calls_of_the_bare_interface)

  # ---- B. the linked library is not installed: the implementation and the test issuer refuse with their own code (the import of the library is made impossible for the length of one call)
  no_such_entry = object()

  def call_with_the_linked_library_made_unimportable(call: Any) -> Any:
    saved_entry = sys.modules.get("anoncreds", no_such_entry)
    sys.modules["anoncreds"] = None  # type: ignore[assignment]  # a None entry makes `import anoncreds` raise ImportError
    try:
      return call()
    finally:
      if saved_entry is no_such_entry:
        sys.modules.pop("anoncreds", None)
      else:
        sys.modules["anoncreds"] = saved_entry  # type: ignore[assignment]

  expect_a_library_refusal(lambda: call_with_the_linked_library_made_unimportable(lambda: ADAPTER.AnonCredsVersion_0_2_3_CredentialLibrary()), "credential_library_unavailable",
                           "the implementation of the interface without the linked library", ("anoncreds",))
  expect_a_library_refusal(lambda: call_with_the_linked_library_made_unimportable(lambda: make_an_issuer(supports_revocation=False, maximum_number_of_credentials=0, tails_directory_path=None)),
                           "credential_library_unavailable", "the test issuer without the linked library", ("anoncreds",))
  require_that(sys.modules.get("anoncreds") is not None, "the linked library is importable again after those two rows")
  count_the_refusals_of_the_section_that_ends_here("rows_of_the_missing_library")

  # ---- C. every reader takes a JSON object in a text: anything else is refused with `input_malformed` and a message that says which of the three it is
  document_readers = (
    ("read_the_facts_of_a_credential", lambda text: library.read_the_facts_of_a_credential(text), "a credential"),
    ("read_the_timestamp_of_a_status_list", lambda text: library.read_the_timestamp_of_a_status_list(text), "a status list"),
    ("read_whether_a_registry_index_is_revoked_in_a_status_list", lambda text: library.read_whether_a_registry_index_is_revoked_in_a_status_list(text, 1), "a status list"),
    ("read_the_tails_file_path_of_a_registry_definition", lambda text: library.read_the_tails_file_path_of_a_registry_definition(text), "a revocation registry definition"),
    ("read_the_nonce_of_a_credential_offer", lambda text: library.read_the_nonce_of_a_credential_offer(text), "a credential offer"),
    ("list_what_a_credential_presentation_claims", lambda text: library.list_what_a_credential_presentation_claims(text), "a credential presentation"))
  texts_that_are_not_json_objects = (
    ("a number", 5, "must be a JSON text"), ("None", None, "must be a JSON text"), ("bytes", b"{}", "must be a JSON text"),
    ("a text that is not JSON", "this is not JSON", "is not valid JSON"), ("an empty text", "", "is not valid JSON"),
    ("a JSON list", "[1, 2]", "must be a JSON object"), ("a JSON text", "\"text\"", "must be a JSON object"), ("a JSON number", "5", "must be a JSON object"))
  for method_name, read_the_document, what_the_document_is in document_readers:
    for description, text, phrase in texts_that_are_not_json_objects:
      expect_a_library_refusal(lambda read_the_document=read_the_document, text=text: read_the_document(text), "input_malformed", f"{method_name} given {description}", (what_the_document_is, phrase))

  # ---- D. the readers one by one: what they accept (the answer is the value that the document holds) and what they refuse, each limit inside and outside
  def status_list_text(flags: Any = (0, 1, 0), timestamp: Any = 5) -> str:
    return json.dumps({"revocationList": list(flags) if isinstance(flags, (list, tuple)) else flags, "timestamp": timestamp})

  for timestamp in (0, 5, 1800000000):
    require_that(library.read_the_timestamp_of_a_status_list(status_list_text(timestamp=timestamp)) == timestamp, f"the timestamp {timestamp} of a status list is read as it is")
  for description, status_list in (("no timestamp", json.dumps({"revocationList": [0]})), ("a negative timestamp", status_list_text(timestamp=-1)), ("a timestamp that is a text", status_list_text(timestamp="5")),
                                   ("a timestamp that is a decimal number", status_list_text(timestamp=5.0)), ("a timestamp that is true", status_list_text(timestamp=True)),
                                   ("a timestamp that is null", status_list_text(timestamp=None)), ("a timestamp that is a list", status_list_text(timestamp=[5]))):
    expect_a_library_refusal(lambda status_list=status_list: library.read_the_timestamp_of_a_status_list(status_list), "input_malformed", f"the timestamp of a status list with {description}", ("timestamp",))
  for index, expected_flag in ((0, False), (1, True), (2, False)):
    require_that(library.read_whether_a_registry_index_is_revoked_in_a_status_list(status_list_text((0, 1, 0)), index) is expected_flag, f"the flag at the index {index} of the list 0 1 0 is {expected_flag}")
  require_that(library.read_whether_a_registry_index_is_revoked_in_a_status_list(status_list_text((0, 1)), 1) is True, "the last index of a list of two is readable")
  require_that(library.read_whether_a_registry_index_is_revoked_in_a_status_list(status_list_text((1,)), 0) is True, "the only index of a list of one is readable")
  require_that(library.read_whether_a_registry_index_is_revoked_in_a_status_list(status_list_text((2, 0)), 0) is False, "a flag that is not 1 (here 2) means not revoked")
  for description, status_list, index in (("the index equal to the length of the list", status_list_text((0, 1, 0)), 3), ("a negative index", status_list_text((0, 1, 0)), -1),
                                          ("an index far outside", status_list_text((0, 1, 0)), 99), ("an index that is a text", status_list_text((0, 1, 0)), "1"),
                                          ("an index that is true", status_list_text((0, 1, 0)), True), ("an index that is a decimal number", status_list_text((0, 1, 0)), 1.0),
                                          ("an index that is None", status_list_text((0, 1, 0)), None), ("an empty list", status_list_text(()), 0),
                                          ("a list that is a text", status_list_text("010"), 0), ("a list that is a JSON object", status_list_text({"0": 1}), 0),
                                          ("no list", json.dumps({"timestamp": 5}), 0)):
    expect_a_library_refusal(lambda status_list=status_list, index=index: library.read_whether_a_registry_index_is_revoked_in_a_status_list(status_list, index), "input_malformed",
                             f"the flag of a status list with {description}", ("registry index",))
  require_that(library.read_the_tails_file_path_of_a_registry_definition(json.dumps({"value": {"tailsLocation": "/a/b"}})) == "/a/b", "the tails file path of a registry definition is read as it is")
  for description, definition in (("no value", "{}"), ("an empty value", json.dumps({"value": {}})), ("a value that is a number", json.dumps({"value": 5})),
                                  ("a value that is null", json.dumps({"value": None})), ("a value that is a text", json.dumps({"value": "x"}))):
    expect_a_library_refusal(lambda definition=definition: library.read_the_tails_file_path_of_a_registry_definition(definition), "input_malformed", f"the tails file path of a definition with {description}",
                             ("tails file",))
  for nonce in ("0", "7", "123456789012345678901234567890"):
    require_that(library.read_the_nonce_of_a_credential_offer(json.dumps({"nonce": nonce})) == nonce, f"the nonce {nonce} of a credential offer is read as it is")
  for description, offer in (("no nonce", "{}"), ("a nonce that is a number", json.dumps({"nonce": 5})), ("an empty nonce", json.dumps({"nonce": ""})), ("a nonce with a letter", json.dumps({"nonce": "12a"})),
                             ("a nonce with a space", json.dumps({"nonce": " 12"})), ("a nonce with a line end after it", json.dumps({"nonce": "12\n"})),
                             ("a nonce with a superscript two (it is a digit of Unicode)", json.dumps({"nonce": "\u00b2"})), ("a nonce with an Arabic-Indic three", json.dumps({"nonce": "\u0663"})),
                             ("a nonce with a decimal point", json.dumps({"nonce": "1.5"}))):
    expect_a_library_refusal(lambda offer=offer: library.read_the_nonce_of_a_credential_offer(offer), "input_malformed", f"the nonce of a credential offer with {description}", ("nonce",))
  for description, credential in (("no values", json.dumps({"cred_def_id": "x", "schema_id": "y"})), ("values that are a number", json.dumps({"values": 5, "cred_def_id": "x", "schema_id": "y"})),
                                  ("a value that is a number", json.dumps({"values": {"a": 5}, "cred_def_id": "x", "schema_id": "y"})),
                                  ("a value without raw", json.dumps({"values": {"a": {"encoded": "1"}}, "cred_def_id": "x", "schema_id": "y"}))):
    expect_a_library_refusal(lambda credential=credential: library.read_the_facts_of_a_credential(credential), "input_malformed", f"the facts of a credential with {description}", ("credential", "expected fields"))
  expect_a_library_refusal(lambda: library.read_the_facts_of_a_credential(json.dumps({"values": {}, "cred_def_id": "x", "schema_id": "y"})), "credential_library_refused",
                           "the facts of a credential that has the fields but that the linked library cannot load", ("linked library refused",))
  count_the_refusals_of_the_section_that_ends_here("rows_of_the_readers")

  # ---- E. a real credential and a real presentation made with the adapter: what the claims of the presentation say, and the rows that damage them one by one
  issuer = make_an_issuer()
  link_secret = library.create_a_link_secret()
  credential = anoncreds_helpers.issue_a_credential_directly_to_a_wallet(library, issuer, link_secret, {"a": "5"}, "entropy-check-9-first")
  second_credential = anoncreds_helpers.issue_a_credential_directly_to_a_wallet(library, issuer, link_secret, {"a": "6"}, "entropy-check-9-second")
  record = issuer.current_public_record()
  facts = library.read_the_facts_of_a_credential(credential)
  require_that(facts.raw_attribute_values == {"a": "5"} and facts.revocation_registry_index == 1 and facts.revocation_registry_identifier == record.revocation_registry_definition_identifier
               and facts.credential_definition_identifier == record.credential_definition_identifier and facts.schema_identifier == record.schema_identifier,
               "the facts of a real credential: its raw values, its index in the registry (the first free one, 1), its registry, its definition and its schema")
  require_that(library.read_the_facts_of_a_credential(second_credential).revocation_registry_index == 2, "the second credential of the issuer has the index 2")
  tails_file_path = library.read_the_tails_file_path_of_a_registry_definition(record.revocation_registry_definition_text)
  require_that(Path(tails_file_path).is_file(), "the tails file path that the adapter reads from the registry definition is a file")
  schemas = {record.schema_identifier: record.schema_text}
  definitions = {record.credential_definition_identifier: record.credential_definition_text}

  def make_a_request_text(non_revoked: Any, minimum: int = 1) -> str:
    predicate: Dict[str, Any] = {"name": "a", "p_type": ">=", "p_value": minimum, "restrictions": [{"cred_def_id": record.credential_definition_identifier}]}
    if non_revoked is not None:
      predicate["non_revoked"] = non_revoked
    return json.dumps({"name": "check-9", "version": "1.0", "nonce": "123456789", "requested_attributes": {}, "requested_predicates": {"p1": predicate}})

  def make_a_presentation(request_text: str, timestamp: Optional[int], with_the_revocation_state: bool = True) -> str:
    state = (record.revocation_registry_definition_text, record.revocation_status_list_text, tails_file_path) if with_the_revocation_state else None
    return library.create_a_credential_presentation(presentation_request_text=request_text, credentials_to_present=[ADAPTER.CredentialToPresent(credential, ("p1",), timestamp, state)],
                                                    link_secret_text=link_secret, schemas_by_identifier_text=schemas, credential_definitions_by_identifier_text=definitions)

  def verify_a_presentation(presentation_text: str, request_text: str, status_lists: Optional[List[str]] = None) -> bool:
    return library.verify_a_credential_presentation(
      presentation_text=presentation_text, presentation_request_text=request_text, schemas_by_identifier_text=schemas, credential_definitions_by_identifier_text=definitions,
      revocation_registry_definitions_by_identifier_text={record.revocation_registry_definition_identifier: record.revocation_registry_definition_text},
      revocation_status_list_texts=[record.revocation_status_list_text] if status_lists is None else status_lists)

  request_text = make_a_request_text({"from": 100, "to": 100})
  presentation_text = make_a_presentation(request_text, 100)
  require_that(verify_a_presentation(presentation_text, request_text) is True, "the control: the real presentation with a non-revocation proof is accepted by the linked library")
  claims = library.list_what_a_credential_presentation_claims(presentation_text)
  require_that(len(claims.sub_proofs) == 1 and claims.sub_proofs[0].credential_definition_identifier == record.credential_definition_identifier
               and claims.sub_proofs[0].schema_identifier == record.schema_identifier and claims.sub_proofs[0].revocation_registry_identifier == record.revocation_registry_definition_identifier
               and claims.sub_proofs[0].status_list_timestamp == 100 and claims.sub_proofs[0].predicates == (ADAPTER.ProvenPredicate("a", "GE", 1),)
               and claims.index_of_the_sub_proof_for_each_predicate_referent == {"p1": 0} and (claims.number_of_revealed_attributes, claims.number_of_self_attested_attributes,
                                                                                               claims.number_of_unrevealed_attributes) == (0, 0, 0),
               "the claims of the real presentation: one sub-proof with the definition, the schema, the registry, the timestamp and the predicate a >= 1; the predicate p1 answered by the sub-proof 0; nothing revealed",
               str(claims))
  presentation_without_revocation_text = make_a_presentation(make_a_request_text(None), None, with_the_revocation_state=False)
  claims_without_revocation = library.list_what_a_credential_presentation_claims(presentation_without_revocation_text)
  require_that(claims_without_revocation.sub_proofs[0].status_list_timestamp is None, "a presentation made without a non-revocation proof has no timestamp in its claims")
  require_that(claims_without_revocation.sub_proofs[0].revocation_registry_identifier == record.revocation_registry_definition_identifier,
               "and it still names the registry of the credential (the linked library does that for every credential that has one)")

  def refused_claims_after(edit_the_document: Any, description: str, words: Tuple[str, ...]) -> None:
    document = json.loads(presentation_text)
    edit_the_document(document)
    expect_a_library_refusal(lambda: library.list_what_a_credential_presentation_claims(json.dumps(document)), "presentation_malformed", description, words)

  def set_the_identifiers(value: Any) -> Any:
    return lambda document: document.__setitem__("identifiers", value)

  def set_the_proofs(value: Any) -> Any:
    return lambda document: document["proof"].__setitem__("proofs", value)

  def set_the_value_of_the_predicate(value: Any) -> Any:
    return lambda document: document["proof"]["proofs"][0]["primary_proof"]["ge_proofs"][0]["predicate"].__setitem__("value", value)

  def set_the_timestamp(value: Any) -> Any:
    return lambda document: document["identifiers"][0].__setitem__("timestamp", value)

  def set_the_index_of_the_sub_proof(value: Any) -> Any:
    return lambda document: document["requested_proof"]["predicates"]["p1"].__setitem__("sub_proof_index", value)

  def delete_a_field(path: Tuple[Any, ...]) -> Any:
    def delete(document: Any) -> None:
      holder = document
      for step in path[:-1]:
        holder = holder[step]
      del holder[path[-1]]
    return delete

  document_of_the_presentation = json.loads(presentation_text)
  for description, edit in (("identifiers that are a JSON object", set_the_identifiers({"a": 1})), ("identifiers that are a text", set_the_identifiers("x")),
                            ("proofs that are a JSON object", set_the_proofs({"a": 1})), ("proofs that are a text", set_the_proofs("x")),
                            ("one identifier too many", set_the_identifiers(document_of_the_presentation["identifiers"] * 2)), ("no proof for the identifier", set_the_proofs([]))):
    refused_claims_after(edit, f"claims of a presentation with {description}", ("equal length",))
  for description, value in (("a value that is true", True), ("a value that is a text", "1"), ("a value that is a decimal number", 1.5), ("a value that is null", None)):
    refused_claims_after(set_the_value_of_the_predicate(value), f"claims of a presentation with a predicate with {description}", ("integer value",))
  for description, value in (("a timestamp that is a text", "100"), ("a timestamp that is true", True), ("a timestamp that is a decimal number", 100.0), ("a timestamp that is a list", [100])):
    refused_claims_after(set_the_timestamp(value), f"claims of a presentation with {description}", ("timestamp must be an integer",))
  for description, value in (("the index of a sub-proof equal to the number of sub-proofs", 1), ("a negative index of a sub-proof", -1), ("an index of a sub-proof that is true", True),
                             ("an index of a sub-proof that is a text", "0"), ("an index of a sub-proof that is a decimal number", 0.0), ("an index of a sub-proof that is null", None)):
    refused_claims_after(set_the_index_of_the_sub_proof(value), f"claims of a presentation with {description}", ("sub-proof that does not exist",))
  for description, path in (("no requested proof", ("requested_proof",)), ("no list of identifiers", ("identifiers",)), ("no proof", ("proof",)), ("no schema in an identifier", ("identifiers", 0, "schema_id")),
                            ("no credential definition in an identifier", ("identifiers", 0, "cred_def_id")), ("no primary proof", ("proof", "proofs", 0, "primary_proof")),
                            ("no predicate in a proof", ("proof", "proofs", 0, "primary_proof", "ge_proofs", 0, "predicate")), ("no attribute name in a predicate", ("proof", "proofs", 0, "primary_proof", "ge_proofs", 0, "predicate", "attr_name")),
                            ("no revealed attributes", ("requested_proof", "revealed_attrs")), ("no self-attested attributes", ("requested_proof", "self_attested_attrs")),
                            ("no unrevealed attributes", ("requested_proof", "unrevealed_attrs")), ("no predicates in the requested proof", ("requested_proof", "predicates"))):
    refused_claims_after(delete_a_field(path), f"claims of a presentation with {description}", ("expected fields",))
  count_the_refusals_of_the_section_that_ends_here("rows_of_the_claims")

  # ---- F. what the adapter makes of the failures of the linked library: three stable codes, and a message that is cut
  expect_a_library_refusal(lambda: library.create_a_credential_request(credential_definition_text="{}", link_secret_text=link_secret, link_secret_name_text="default", credential_offer_text="{}", entropy_text="e"),
                           "credential_library_refused", "a credential request that the linked library cannot make", ("linked library refused",))
  expect_a_library_refusal(lambda: library.process_an_issued_credential(credential_text="{}", credential_request_metadata_text="{}", link_secret_text=link_secret, credential_definition_text="{}",
                                                                          revocation_registry_definition_text=None), "credential_library_refused", "an issued credential that the linked library cannot process")
  expect_a_library_refusal(lambda: verify_a_presentation("{}", request_text), "credential_library_refused", "a presentation that the linked library cannot load")
  expect_a_library_refusal(lambda: make_a_presentation(request_text, None), "credential_library_refused", "a timestamp without a revocation state is refused by the linked library",
                           ("timestamp and revocation state",))
  expect_a_library_refusal(lambda: make_a_presentation(make_a_request_text(None, minimum=6), None, with_the_revocation_state=False), "predicate_not_satisfied",
                           "a predicate that the credential does not satisfy (a >= 6 for the value 5)")
  require_that(verify_a_presentation(make_a_presentation(make_a_request_text(None, minimum=5), None, with_the_revocation_state=False), make_a_request_text(None, minimum=5)) is True,
               "the control: the predicate a >= 5 for the value 5 is proven and accepted")
  for description, timestamp in (("a timestamp one second after the interval of the request", 101), ("a timestamp far after the interval", 5000)):
    presentation_for_another_time = make_a_presentation(request_text, timestamp)
    expect_a_library_refusal(lambda presentation_for_another_time=presentation_for_another_time: verify_a_presentation(presentation_for_another_time, request_text), "status_list_timestamp_invalid",
                             f"the verification of a presentation with {description}", ("timestamp",))
  expect_a_library_refusal(lambda: verify_a_presentation(make_a_presentation(make_a_request_text({"from": 200, "to": 300}), 100), make_a_request_text({"from": 200, "to": 300})), "status_list_timestamp_invalid",
                           "the verification of a presentation with a timestamp before the interval of the request", ("timestamp",))
  expect_a_library_refusal(lambda: verify_a_presentation(presentation_text, request_text, status_lists=[]), "credential_library_refused",
                           "the verification of a presentation without the status list that its timestamp needs")

  class StandInForTheLinkedLibraryThatFailsWithALongMessage:
    """What the linked library might do in another version: fail with a message that echoes a long input (and a private value)."""

    def create_link_secret(self) -> str:
      raise RuntimeError("PRIVATE-VALUE-" + "x" * 500)

  library_with_the_long_failure = ADAPTER.AnonCredsVersion_0_2_3_CredentialLibrary()
  library_with_the_long_failure._library = StandInForTheLinkedLibraryThatFailsWithALongMessage()
  try:
    library_with_the_long_failure.create_a_link_secret()
  except ADAPTER.CredentialLibraryRefused as problem:
    # the message of the stand-in is "PRIVATE-VALUE-" (14 characters) and 500 letters x: the first 160 characters are the 14 and 146 letters, after the prefix of 28 characters
    require_that(problem.reason_code == "credential_library_refused" and problem.safe_message.startswith("the linked library refused: PRIVATE-VALUE-") and len(problem.safe_message) == 28 + 160
                 and problem.safe_message.endswith("x" * 146),
                 "a failure of the linked library with a long message is passed on with the first 160 characters of the message and no more", f"{len(problem.safe_message)} characters")
  else:
    raise AssertionError("a failure of the stand-in for the linked library was not turned into a refusal")
  count_the_refusals_of_the_section_that_ends_here("rows_of_the_translation_of_failures_of_the_linked_library")

  # ---- G. the test issuer: what it accepts and what it refuses, the capacity of its registry, the revocation of an index
  # the two rows that hand a NUMBER where a text belongs run in a process that may die (the native library aborts the process on them; see the comment at the source of that process)
  expect_these_test_issuers_to_be_refused_by_a_process_that_may_die((("an issuer identifier that is a number", {"issuer_identifier": 5}), ("a schema name that is a number", {"schema_name": 5})), "input_malformed")
  for description, changes in (
      ("an issuer identifier that is not a did", {"issuer_identifier": "insurer"}),
      ("an issuer identifier with a line end after it", {"issuer_identifier": "did:example:insurer\n"}), ("a did method of 21 characters", {"issuer_identifier": "did:" + "a" * 21 + ":x"}),
      ("a did method with a capital", {"issuer_identifier": "did:Example:x"}), ("a did without an identifier", {"issuer_identifier": "did:example:"}),
      ("a did identifier of 101 characters", {"issuer_identifier": "did:example:" + "x" * 101}),
      ("an empty schema name", {"schema_name": ""}), ("a schema name with a capital", {"schema_name": "Insurance"}), ("a schema name of 41 characters", {"schema_name": "a" * 41}),
      ("a schema name with a line end after it", {"schema_name": "insurance\n"}), ("a schema name with a space", {"schema_name": "in surance"}),
      ("a registry of size 0", {"maximum_number_of_credentials": 0}), ("a registry of size 1001", {"maximum_number_of_credentials": 1001}), ("a registry of size -1", {"maximum_number_of_credentials": -1}),
      ("a registry of a size that is a text", {"maximum_number_of_credentials": "10"}), ("a registry of a size that is a decimal number", {"maximum_number_of_credentials": 10.0}),
      ("a registry of a size that is None", {"maximum_number_of_credentials": None}), ("no tails directory", {"tails_directory_path": None}), ("an empty tails directory path", {"tails_directory_path": ""})):
    expect_a_library_refusal(lambda changes=changes: make_an_issuer(**changes), "input_malformed", f"the test issuer with {description}")
  count_the_refusals_of_the_section_that_ends_here("rows_of_the_refused_test_issuers")

  issuer_with_the_longest_names = make_an_issuer(issuer_identifier="did:" + "a" * 20 + ":" + "x" * 100, schema_name="s" * 40, maximum_number_of_credentials=1000)
  require_that(issuer_with_the_longest_names.current_public_record().schema_identifier.endswith("/SCHEMA/" + "s" * 40 + "/1.0"),
               "the test issuer with the longest did, the longest schema name and the largest registry (1000) is made")
  issuer_with_a_registry_of_one = make_an_issuer(issuer_identifier="did:example:one", maximum_number_of_credentials=1)
  first_and_only_credential = anoncreds_helpers.issue_a_credential_directly_to_a_wallet(library, issuer_with_a_registry_of_one, link_secret, {"a": "5"}, "entropy-check-9-one")
  require_that(library.read_the_facts_of_a_credential(first_and_only_credential).revocation_registry_index == 1, "a registry of size 1 issues the credential with the index 1")
  expect_a_library_refusal(lambda: anoncreds_helpers.issue_a_credential_directly_to_a_wallet(library, issuer_with_a_registry_of_one, link_secret, {"a": "5"}, "entropy-check-9-one-too-many"),
                           "revocation_registry_full", "the second credential of a registry of size 1", ("no free index",))
  issuer_without_revocation = make_an_issuer(issuer_identifier="did:example:norevocation", supports_revocation=False, maximum_number_of_credentials=0, tails_directory_path=None)
  record_without_revocation = issuer_without_revocation.current_public_record()
  require_that(record_without_revocation.revocation_registry_definition_identifier is None and record_without_revocation.revocation_registry_definition_text is None
               and record_without_revocation.revocation_status_list_text is None, "the record of an issuer without revocation has no registry and no status list")
  expect_a_library_refusal(lambda: issuer_without_revocation.revoke_the_credential_at_a_registry_index(registry_index=1, new_status_list_timestamp=200), "input_malformed",
                           "the revocation by an issuer without a registry", ("no revocation registry",))
  expect_a_library_refusal(lambda: issuer_without_revocation.publish_a_status_list_with_a_new_timestamp_only(new_status_list_timestamp=200), "input_malformed",
                           "the republication of a status list by an issuer without a registry", ("no revocation registry",))
  for description, index in (("the index 0, which no credential has", 0), ("the index 3, which no credential has yet", 3), ("a negative index", -1), ("an index far outside", 99),
                             ("an index that is true", True), ("an index that is a text", "1"), ("an index that is a decimal number", 1.0), ("an index that is None", None)):
    expect_a_library_refusal(lambda index=index: issuer.revoke_the_credential_at_a_registry_index(registry_index=index, new_status_list_timestamp=200), "input_malformed",
                             f"the revocation of {description}", ("issued",))
  require_that(json.loads(issuer.current_public_record().revocation_status_list_text)["revocationList"] == [0, 0, 0, 0] and library.read_the_timestamp_of_a_status_list(issuer.current_public_record().revocation_status_list_text) == 100,
               "after those eight refusals the status list of the issuer is unchanged (four positions for a registry of three credentials; its timestamp is still 100)")
  record_after_the_revocation = issuer.revoke_the_credential_at_a_registry_index(registry_index=2, new_status_list_timestamp=200)
  flags_after_the_revocation = [library.read_whether_a_registry_index_is_revoked_in_a_status_list(record_after_the_revocation.revocation_status_list_text, index) for index in (0, 1, 2, 3)]
  require_that(flags_after_the_revocation == [False, False, True, False] and library.read_the_timestamp_of_a_status_list(record_after_the_revocation.revocation_status_list_text) == 200,
               "the revocation of the index 2 (the last one issued) lists exactly that index as revoked and gives the new status list the new timestamp", str(flags_after_the_revocation))
  record_after_the_republication = issuer.publish_a_status_list_with_a_new_timestamp_only(new_status_list_timestamp=300)
  require_that(library.read_the_timestamp_of_a_status_list(record_after_the_republication.revocation_status_list_text) == 300
               and [library.read_whether_a_registry_index_is_revoked_in_a_status_list(record_after_the_republication.revocation_status_list_text, index) for index in (0, 1, 2, 3)] == flags_after_the_revocation,
               "the republication gives the status list a newer timestamp and keeps the same revocations")
  count_the_refusals_of_the_section_that_ends_here("rows_of_the_test_issuers_that_issue_and_revoke")
  counts["refusals_expected"] = len(_STATE["descriptions_of_the_refusals_expected_by_check_9"])

  evidence["check_9"] = counts
  print("      PASS")


CHECKS = [
  ("the_linked_library_is_named_and_behind_one_interface", lambda evidence: run_check_1_the_linked_library_is_named_and_behind_one_interface(evidence)),
  ("the_honest_cases_and_the_formulas_written_in_this_file", lambda evidence: run_check_2_the_honest_cases_and_the_formulas_written_in_this_file(evidence)),
  ("the_honest_wallet_refuses_each_with_its_own_reason_code", lambda evidence: run_check_3_the_honest_wallet_refuses_each_with_its_own_reason_code(evidence)),
  ("the_cheating_wallet_is_refused_by_the_verifier_with_its_own_reasons", lambda evidence: run_check_4_the_cheating_wallet_is_refused_by_the_verifier_with_its_own_reasons(evidence)),
  ("the_shape_and_the_tie", lambda evidence: run_check_5_the_shape_and_the_tie(evidence)),
  ("nothing_private_in_the_text", lambda evidence: run_check_6_nothing_private_in_the_text(evidence)),
  ("what_it_does_not_do_and_the_negative_controls", lambda evidence: run_check_7_what_it_does_not_do_and_the_negative_controls(evidence)),
  ("every_limit_inside_and_outside_and_every_refusal_of_a_malformed_input",
   lambda evidence: run_check_8_every_limit_inside_and_outside_and_every_refusal_of_a_malformed_input(evidence)),
  ("the_adapter_of_the_linked_library_every_reading_and_every_refusal",
   lambda evidence: run_check_9_the_adapter_of_the_linked_library_every_reading_and_every_refusal(evidence)),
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
