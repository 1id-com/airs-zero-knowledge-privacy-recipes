"""Phase 7 gate C7.2 R10 SAME SUBJECT WITH REAL ANONCREDS (library `anoncreds` 0.2.3, Apache-2.0): two issuers (an insurer with a revocation registry, a regulator) issue to ONE wallet whose LINK SECRET is the
binding; the credentials are shown together in one presentation that ties to an agent exactly as in R9; and ISSUANCE IS BOUND TO AN AIRS PRESENTATION: the issuer's offer carries a nonce, the wallet makes
its credential request, then a REAL R1 presentation whose challenge covers the offer's nonce and the digest of the request; the issuer verifies it (the requester is a member of the agents' list, its
nickname at the issuer's scope is fresh) and issues only then, once for each nickname and credential definition.

RUN PRECONDITIONS: project virtualenv python with `cryptography` and the distribution `anoncreds` 0.2.3; `npm ci` done and the R1/R2 parameters built (`make parameters`); the test world of a second list
publisher (built once by the world builder, a minute). No network. About 20 real R1/R2 proofs of about 3 s each and as many verifications of about 1.5 s.

What this file writes itself (never taken from the library it tests): the composition challenge of the issuance (`oracle_composition_challenge_wire_text` of tools/phase7_gate_helpers.py over the digest of
the offer's nonce and the digest of the request); the 12 written forms of private values that are scanned for in the texts of the issuance (with the boundary rule of gate C7.1); the reason codes of every
refusal (typed here).

Checks (all GATED):
  1. the linked library is named in `recipes/r10-same-subject/LINKED_LIBRARIES.json`, which equals the installed distribution's metadata and names the interface of R9 as the only way to the library;
     no Python file of R10 imports `anoncreds`.
  2. ISSUANCE BOUND TO AN AIRS PRESENTATION: the agent at position 7 (wallet A) and the agent at position 8 (wallet B) each obtain an insurance credential and a licence credential; the R1 presentation of each
     request has this file's challenge over the offer's nonce and the digest of the request; the nickname at each issuer is the R1 nickname at that issuer's scope; the wallet processes the credential
     (the library checks it against the request metadata and the link secret).
  3. ISSUANCE REFUSALS: a request other than the one covered (`challenge_mismatch`), the presentation of an earlier request replayed for a NEW offer (`challenge_mismatch`) and for the SAME offer
     (`offer_unknown`, the offer is spent by its first use), an offer that this issuer never made (`offer_unknown`), a request that is not a text (`credential_request_malformed`), an agent that is not
     on the list (its wallet refuses, and a wallet with a list of its own publisher is refused by the issuer: `root_not_trusted`), a second request of the same nickname for the same credential definition
     (`credential_already_issued_to_this_agent`), a request for another issuer's offer (refused by the library, the nickname is NOT recorded and the same agent then gets its credential with a proper request);
     no refusal issues anything (the number of credentials issued is checked after each).
  4. ONE SUBJECT BEHIND TWO CREDENTIALS: the presentation of A's insurance and A's licence with A's link secret is accepted (R1 form and R2 form), the same for B with B's link secret (each subject alone is
     accepted); a presentation that mixes the credentials of A and B is refused with either link secret (`credential_proof_invalid`: the library says False and the verifier cannot tell a mixture from another
     invalid proof); a one-slot requirement is refused by the R10 functions (`requirement_is_not_about_two_credentials`).
  5. NOTHING PRIVATE IN THE TEXT: the texts of the issuance (offer, request, the presentation of the request) and the two-credential presentation are scanned for the link secrets and the agents' secrets
     (decimal and hexadecimal) and for the written forms of the attribute values (with the boundary rule); none is found.
  6. WHAT IT DOES NOT DO, SHOWN: a lender (wallet A) that lets a borrower (the agent at position 20, which holds no credential) use its credentials and its link secret passes: the presentation is ACCEPTED
     under the borrower's own nickname; with the borrower's OWN link secret and the lender's credentials the proof is refused (`credential_proof_invalid`): the only tie is the link secret, and
     nothing ties the link secret to the AIRS secret after issuance.
  7. negative controls: the issuance challenge changes with the fresh challenge, the offer's nonce and the request and is this file's formula; it is refused for an offer nonce that is not a decimal text
     (also one of the digits that `str.isdigit` accepts and ASCII does not: a superscript two, Arabic-Indic digits) and for an empty request and a request that cannot be written as UTF-8 (a lone surrogate);
     the requirement of two credentials is refused for one slot, for three slots and for slots that trust one definition.
  8. THE REFUSALS THAT THE MODULE PASSES ON AND THE LIMITS OF THE ISSUER (added after the mutation calibration of this gate on 2026-12-17 showed four holes): the wallet function of R10 turns a refusal of
     R9 (a fresh challenge that is not a challenge, a credential of no trusted issuer, no credential at all, an agent that is not on the list) into a refusal of R10 with the code and the message of R9; a wallet
     given an offer or a credential that is not JSON is refused; the size of a request is limited in OCTETS (40000 accepted, 40001 refused, 20000 two-octet characters accepted, 20001 refused), an empty request,
     a lone surrogate and a request that is not a text are refused with a verdict and never an exception, and a malformed request spends its offer; a fresh challenge of any type is `offer_unknown`; an issuer whose
     library cannot read the nonce of its own offer (a library double of one method) answers `credential_request_malformed`; TWO REQUESTS OF ONE AGENT THAT ARRIVE TOGETHER ARE ISSUED ONCE (the first is held
     inside the issuance of an issuer double, the other must wait at the lock and is then refused: "Thread-safe" is a claim of the module); an issuer is not made for an origin that is not an origin
     (four rows); the text of an issuer shows its origin and the count only.
     This check and check 7 found two defects of the module: `str.isdigit` let a superscript two and the digits of other scripts through to an `encode("ascii")` that raised a UnicodeEncodeError, and a
     request that holds a lone surrogate made the issuer raise a UnicodeEncodeError instead of answering `credential_request_malformed`.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_7_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c7_2_r10_same_subject.json
Approximate runtime: about 3 minutes (20 real proofs and their verifications, a second test world on the first run).
"""
from __future__ import annotations

import ast
import hashlib
import importlib.metadata
import json
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase7_anoncreds_gate_helpers as anoncreds_helpers  # noqa: E402
import phase7_gate_helpers as phase7_helpers  # noqa: E402
from phase2_test_world_builder import load_or_build_test_world  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module  # noqa: E402

NUMBER_OF_CHECKS = 8
R9 = anoncreds_helpers.HIDDEN_QUALIFICATION_RECIPE
ADAPTER = anoncreds_helpers.CREDENTIAL_LIBRARY_MODULE
R10 = load_recipe_module("r10-same-subject", "same_subject")
NOW = anoncreds_helpers.GATE_CLOCK_UNIX_SECONDS
VERIFIER_ORIGIN = anoncreds_helpers.VERIFIER_ORIGIN
INSURER_ORIGIN = anoncreds_helpers.INSURER_ORIGIN
REGULATOR_ORIGIN = anoncreds_helpers.REGULATOR_ORIGIN
POSITION_OF_A = anoncreds_helpers.POSITION_OF_THE_AGENT_OF_THE_WALLET
POSITION_OF_B = anoncreds_helpers.POSITION_OF_THE_AGENT_OF_ANOTHER_WALLET
POSITION_OF_THE_BORROWER = anoncreds_helpers.POSITION_OF_THE_AGENT_THAT_BORROWS
POSITION_OF_AN_AGENT_THAT_ASKS_TWICE = 9
POSITION_OF_AN_AGENT_FOR_THE_REFUSALS = 10
LINKED_LIBRARIES_FILE_OF_R10 = PROJECT_ROOT / "recipes" / "r10-same-subject" / "LINKED_LIBRARIES.json"
INTERFACE_FILE_OF_R9 = "recipes/r9-hidden-qualification/python/anoncreds_credential_library_behind_our_own_interface.py"
MESSAGE_LABEL_OF_AN_ISSUANCE = b"issuance\x00"
# A canonical nonzero challenge text (its top octet 0x12 keeps the value below the field's modulus) that no issuer or verifier of this gate ever issued
NEVER_ISSUED_FRESH_CHALLENGE_WIRE_TEXT = "0x" + "12" * 31 + "13"
ATTRIBUTES_OF_A_INSURANCE = {"coverage_amount": "5000000", "valid_until": "20271231", "license_number": "LIC-A-1"}
ATTRIBUTES_OF_B_INSURANCE = {"coverage_amount": "3000000", "valid_until": "20271231", "license_number": "LIC-B-1"}
# The licence classes are long enough to be scanned for in a text (a one-letter value would be found in any text)
ATTRIBUTES_OF_A_LICENCE = {"licence_class": "GOLD-A-77", "licensed_until": "20270630"}
ATTRIBUTES_OF_B_LICENCE = {"licence_class": "GOLD-B-88", "licensed_until": "20270630"}

_STATE: Dict[str, Any] = {}


def require_that(condition: Any, description_of_what_must_hold: str, details: str = "") -> None:
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold}" + (f": {details}" if details else ""))


def print_check_banner(check_index: int, description: str) -> None:
  print(f"[{check_index}/{NUMBER_OF_CHECKS}] {description} ...")


def agent_arguments(world: Any, position: int) -> Dict[str, Any]:
  return anoncreds_helpers.make_the_arguments_of_an_agent(world, position)


# ------------------------------------------------------------------------------------------------------------------------------------ the world of this gate

class WorldOfTheGateOfR10:
  """Two issuers behind their issuance gates, the agents' world and the wallets' link secrets. Built once."""

  def __init__(self) -> None:
    self.agents_world, self.trusted_roots = anoncreds_helpers.make_the_agents_world_and_its_trusted_roots()
    self.library = ADAPTER.AnonCredsVersion_0_2_3_CredentialLibrary()
    self.tails_directory = ADAPTER.make_a_temporary_tails_directory_for_tests_and_demonstrations()
    self.insurer = ADAPTER.AnonCredsIssuerForTestsAndDemonstrations(
      issuer_identifier="did:example:insurer", schema_name="insurance", attribute_names=anoncreds_helpers.ATTRIBUTE_NAMES_OF_THE_INSURANCE_SCHEMA, supports_revocation=True,
      maximum_number_of_credentials=10, tails_directory_path=self.tails_directory.name, status_list_timestamp=NOW - 600)
    self.regulator = ADAPTER.AnonCredsIssuerForTestsAndDemonstrations(
      issuer_identifier="did:example:regulator", schema_name="licence", attribute_names=anoncreds_helpers.ATTRIBUTE_NAMES_OF_THE_LICENCE_SCHEMA, supports_revocation=False,
      maximum_number_of_credentials=1, tails_directory_path=None, status_list_timestamp=NOW - 600)
    self.insurer_gate = R10.IssuerThatBindsIssuanceToAnAgentsListPresentation(issuer=self.insurer, issuer_origin=INSURER_ORIGIN, trusted_signed_list_roots=self.trusted_roots)
    self.regulator_gate = R10.IssuerThatBindsIssuanceToAnAgentsListPresentation(issuer=self.regulator, issuer_origin=REGULATOR_ORIGIN, trusted_signed_list_roots=self.trusted_roots)
    self.link_secret_of_a = self.library.create_a_link_secret()
    self.link_secret_of_b = self.library.create_a_link_secret()
    self.credentials: Dict[str, str] = {}
    self.texts_of_the_issuance: List[str] = []   # offers, requests and presentations of the successful issuances, scanned by check 5
    self.number_of_issuances_expected = 0

  def public_records(self) -> List[Any]:
    return [self.insurer.current_public_record(), self.regulator.current_public_record()]


def get_the_world() -> Any:
  if "world" not in _STATE:
    began = time.time()
    _STATE["world"] = WorldOfTheGateOfR10()
    print(f"      (the world of the gate was built in {time.time() - began:.1f} s)")
  return _STATE["world"]


def oracle_issuance_challenge(fresh_challenge_wire_text: str, offer_nonce_text: str, request_text: str) -> str:
  message = MESSAGE_LABEL_OF_AN_ISSUANCE + hashlib.sha256(offer_nonce_text.encode("ascii")).digest() + hashlib.sha256(request_text.encode("utf-8")).digest()
  return phase7_helpers.oracle_composition_challenge_wire_text("credential-issuance", fresh_challenge_wire_text, message)


def ask_for_a_credential(world: Any, gate: Any, issuer_origin: str, issuer: Any, position: int, link_secret_text: str, attributes: Dict[str, str], *, agents_world: Any = None,
                         entropy_text: str = "entropy", offer: Any = None) -> Tuple[Any, Any, Any]:
  """Returns (offer, what the wallet made (request, metadata, presentation), the verdict of the issuer). The wallet's refusal is raised as SameSubjectRefused."""
  chosen_offer = gate.make_a_credential_offer_for_one_agent() if offer is None else offer
  asked = R10.create_the_request_and_the_presentation_that_ask_for_a_credential(
    offer=chosen_offer, issuer_public_record=issuer.current_public_record(), link_secret_text=link_secret_text, entropy_text=entropy_text, issuer_origin=issuer_origin,
    **agent_arguments(world.agents_world if agents_world is None else agents_world, position))
  verdict = gate.issue_a_credential_if_the_request_is_covered(
    fresh_challenge_wire_text=chosen_offer.fresh_challenge_wire_text, credential_request_text=asked.credential_request_text, presentation=asked.presentation, attribute_raw_values=attributes,
    challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
  return chosen_offer, asked, verdict


def obtain_a_credential(world: Any, label: str, gate: Any, issuer_origin: str, issuer: Any, position: int, link_secret_text: str, attributes: Dict[str, str]) -> None:
  offer, asked, verdict = ask_for_a_credential(world, gate, issuer_origin, issuer, position, link_secret_text, attributes, entropy_text="entropy-" + label.replace(" ", "-"))
  require_that(verdict.is_issued and verdict.reason_code is None, f"{label}: the issuer issues", str(verdict[:2]))
  world.number_of_issuances_expected += 1
  require_that(gate.get_the_number_of_credentials_issued() >= 1, f"{label}: the issuer counts the credential")
  expected_challenge = oracle_issuance_challenge(offer.fresh_challenge_wire_text, world.library.read_the_nonce_of_a_credential_offer(offer.credential_offer_text), asked.credential_request_text)
  require_that(asked.presentation["challenge"] == expected_challenge, f"{label}: the challenge of the R1 presentation is this file's issuance challenge over the offer's nonce and the request")
  require_that(verdict.agent_nickname_wire_text == asked.presentation["nickname"], f"{label}: the issuer's record of the nickname is the nickname that the R1 presentation proves")
  world.credentials[label] = R10.process_an_issued_credential_in_the_wallet(
    credential_text=verdict.credential_text, credential_request_metadata_text=asked.credential_request_metadata_text, link_secret_text=link_secret_text, issuer_public_record=issuer.current_public_record())
  world.texts_of_the_issuance.extend([offer.credential_offer_text, asked.credential_request_text, json.dumps(asked.presentation, sort_keys=True)])


def make_the_requirement(world: Any) -> Any:
  records = world.public_records()
  return R10.make_the_requirement_of_two_credentials_about_one_subject(
    first_slot=R9.CredentialSlotRequirement("insurance", (records[0].credential_definition_identifier,), (("coverage_amount", anoncreds_helpers.THRESHOLD_OF_THE_REQUIREMENT),), "valid_until", True),
    second_slot=R9.CredentialSlotRequirement("licence", (records[1].credential_definition_identifier,), (), "licensed_until", False), maximum_age_of_a_status_list_in_seconds=86400)


def make_a_same_subject_presentation(world: Any, verifier: Any, credentials: List[str], link_secret_text: str, position: int, form: str = "scoped-nickname") -> Tuple[Dict[str, Any], str]:
  fresh = verifier.issue_a_fresh_challenge_for_one_request()
  presentation = R10.create_a_same_subject_presentation(
    requirement=verifier.requirement, issuer_public_records=verifier.get_the_issuer_public_records(), credential_texts_of_the_wallet=credentials, link_secret_text=link_secret_text,
    fresh_challenge_wire_text_of_the_verifier=fresh, form_of_the_agent_presentation=form, verifier_origin=VERIFIER_ORIGIN, **agent_arguments(world.agents_world, position))
  return presentation, fresh


def verify_a_same_subject_presentation(verifier: Any, presentation: Dict[str, Any], fresh: str) -> Any:
  return verifier.verify_a_presentation(presentation=presentation, fresh_challenge_wire_text=fresh, challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)


def make_the_verifier(world: Any) -> Any:
  return R9.HiddenQualificationVerifier(requirement=make_the_requirement(world), issuer_public_records=world.public_records(), verifier_origin=VERIFIER_ORIGIN, trusted_signed_list_roots=world.trusted_roots)


def expect_this_refusal_of_r10(call: Any, expected_reason_code: str, description: str, words_that_the_message_must_contain: Tuple[str, ...] = ()) -> Any:
  """Runs `call` and requires that it raises EXACTLY the refusal of R10 (not the refusal of R9, not another kind of exception such as a UnicodeEncodeError) with this reason code; returns the refusal."""
  try:
    call()
  except R10.SameSubjectRefused as problem:
    require_that(type(problem) is R10.SameSubjectRefused and problem.reason_code == expected_reason_code, f"{description}: the reason code", f"{problem.reason_code}: {problem.safe_message}")
    for word in words_that_the_message_must_contain:
      require_that(word in problem.safe_message, f"{description}: the message says {word!r}", problem.safe_message)
    return problem
  except Exception as other_problem:  # noqa: BLE001  (any other kind of exception is a failure of this row, said with its type)
    raise AssertionError(f"{description}: expected the refusal {expected_reason_code!r} of R10, got {type(other_problem).__name__}: {str(other_problem)[:200]}") from other_problem
  raise AssertionError(f"{description}: nothing was refused (expected {expected_reason_code!r})")


# ------------------------------------------------------------------------------------------------------------------------------------ check 1

def run_check_1_the_linked_library_is_named_and_r10_does_not_import_it(evidence: Dict[str, Any]) -> None:
  print_check_banner(1, "the linked library is named for R10, the record equals the installed distribution, and R10 reaches the library only through the interface of R9")
  record_file = json.loads(LINKED_LIBRARIES_FILE_OF_R10.read_text(encoding="utf-8"))
  require_that(record_file["format"] == "airs-zkpr-linked-libraries-v1" and record_file["recipe_directory"] == "r10-same-subject", "the record file names its format and its recipe directory")
  require_that(len(record_file["linked_libraries"]) == 1, "R10 links exactly one library")
  entry = record_file["linked_libraries"][0]
  require_that(entry["distribution_name"] == "anoncreds" and entry["version"] == "0.2.3" and entry["licence_spdx_identifier"] == "Apache-2.0", "the record names anoncreds 0.2.3 under Apache-2.0")
  installed_version = importlib.metadata.version("anoncreds")
  require_that(installed_version == entry["version"], "the installed distribution has the version of the record", f"installed {installed_version}")
  classifiers = importlib.metadata.metadata("anoncreds").get_all("Classifier") or []
  require_that(entry["licence_classifier_in_the_distribution_metadata"] in classifiers and entry["licence_classifier_in_the_distribution_metadata"] == "License :: OSI Approved :: Apache Software License",
               "the licence classifier of the record is in the distribution's metadata (Apache Software License)", str(classifiers))
  require_that(entry["our_own_interface"]["file"] == INTERFACE_FILE_OF_R9 and (PROJECT_ROOT / INTERFACE_FILE_OF_R9).is_file(), "the interface that R10 uses is the one of R9")
  require_that(entry["modules_that_may_import_it_directly"] == [], "R10 has no module that imports the library directly")
  importers: List[str] = []
  for path in sorted((PROJECT_ROOT / "recipes" / "r10-same-subject").rglob("*.py")):
    if "__pycache__" in path.parts:
      continue
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"), filename=str(path))):
      names = [alias.name for alias in node.names] if isinstance(node, ast.Import) else ([node.module] if isinstance(node, ast.ImportFrom) and node.module is not None and node.level == 0 else [])
      if any(name == "anoncreds" or name.startswith("anoncreds.") for name in names):
        importers.append(str(path.relative_to(PROJECT_ROOT)))
  require_that(importers == [], "no module of R10 imports the linked library", str(importers))
  evidence["check_1"] = {"distribution": "anoncreds", "version": installed_version, "licence": entry["licence_spdx_identifier"]}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 2

def run_check_2_issuance_bound_to_an_airs_presentation(evidence: Dict[str, Any]) -> None:
  print_check_banner(2, "issuance bound to an AIRS presentation: both wallets obtain both credentials; the challenge covers the offer's nonce and the request")
  world = get_the_world()
  obtain_a_credential(world, "insurance of A", world.insurer_gate, INSURER_ORIGIN, world.insurer, POSITION_OF_A, world.link_secret_of_a, ATTRIBUTES_OF_A_INSURANCE)
  obtain_a_credential(world, "licence of A", world.regulator_gate, REGULATOR_ORIGIN, world.regulator, POSITION_OF_A, world.link_secret_of_a, ATTRIBUTES_OF_A_LICENCE)
  obtain_a_credential(world, "insurance of B", world.insurer_gate, INSURER_ORIGIN, world.insurer, POSITION_OF_B, world.link_secret_of_b, ATTRIBUTES_OF_B_INSURANCE)
  obtain_a_credential(world, "licence of B", world.regulator_gate, REGULATOR_ORIGIN, world.regulator, POSITION_OF_B, world.link_secret_of_b, ATTRIBUTES_OF_B_LICENCE)
  require_that(world.insurer_gate.get_the_number_of_credentials_issued() == 2 and world.regulator_gate.get_the_number_of_credentials_issued() == 2, "each issuer issued exactly two credentials",
               f"{world.insurer_gate.get_the_number_of_credentials_issued()} {world.regulator_gate.get_the_number_of_credentials_issued()}")
  facts = {label: world.library.read_the_facts_of_a_credential(text) for label, text in world.credentials.items()}
  require_that(facts["insurance of A"].raw_attribute_values["coverage_amount"] == "5000000" and facts["licence of B"].raw_attribute_values["licence_class"] == "GOLD-B-88", "the wallets hold the values the issuers signed")
  require_that(facts["insurance of A"].credential_definition_identifier == facts["insurance of B"].credential_definition_identifier != facts["licence of A"].credential_definition_identifier,
               "the two insurance credentials are of one definition and the licences of another")
  evidence["check_2"] = {"credentials_issued": 4, "insurer_issued": world.insurer_gate.get_the_number_of_credentials_issued(), "regulator_issued": world.regulator_gate.get_the_number_of_credentials_issued()}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 3

def run_check_3_issuance_refusals(evidence: Dict[str, Any]) -> None:
  print_check_banner(3, "the issuance refusals: another request, a replayed presentation, an unknown offer, an unlisted agent, a second request of one nickname")
  world = get_the_world()
  if "insurance of A" not in world.credentials:
    run_check_2_issuance_bound_to_an_airs_presentation({})
  gate, origin, issuer = world.insurer_gate, INSURER_ORIGIN, world.insurer
  issued_before = gate.get_the_number_of_credentials_issued()
  refusals: Dict[str, str] = {}
  other_link_secret = world.library.create_a_link_secret()

  def attributes_for_a_refused_request() -> Dict[str, str]:
    return {"coverage_amount": "9000000", "valid_until": "20271231", "license_number": "LIC-REFUSED"}

  # (a) a request other than the one covered: the R1 presentation covers the digest of request 1, the issuer receives request 2 (made for the same offer by the same wallet)
  offer = gate.make_a_credential_offer_for_one_agent()
  asked = R10.create_the_request_and_the_presentation_that_ask_for_a_credential(
    offer=offer, issuer_public_record=issuer.current_public_record(), link_secret_text=other_link_secret, entropy_text="first", issuer_origin=origin, **agent_arguments(world.agents_world, POSITION_OF_AN_AGENT_FOR_THE_REFUSALS))
  other_request_text, _metadata = world.library.create_a_credential_request(
    credential_definition_text=issuer.current_public_record().credential_definition_text, link_secret_text=other_link_secret, link_secret_name_text="default",
    credential_offer_text=offer.credential_offer_text, entropy_text="second")
  require_that(other_request_text != asked.credential_request_text, "the second request of the wallet is another text")
  verdict = gate.issue_a_credential_if_the_request_is_covered(fresh_challenge_wire_text=offer.fresh_challenge_wire_text, credential_request_text=other_request_text, presentation=asked.presentation,
                                                              attribute_raw_values=attributes_for_a_refused_request(), challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
  require_that(not verdict.is_issued and verdict.reason_code == "challenge_mismatch" and verdict.credential_text is None, "(a) a request other than the one covered", str(verdict[:2]))
  refusals["a request other than the one covered"] = verdict.reason_code
  # (b) the offer was spent by that first attempt, whatever its result: the right request with the right presentation is now `offer_unknown`
  verdict = gate.issue_a_credential_if_the_request_is_covered(fresh_challenge_wire_text=offer.fresh_challenge_wire_text, credential_request_text=asked.credential_request_text, presentation=asked.presentation,
                                                              attribute_raw_values=attributes_for_a_refused_request(), challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
  require_that(not verdict.is_issued and verdict.reason_code == "offer_unknown", "(b) the offer is spent by the first attempt", str(verdict[:2]))
  refusals["the offer already spent by an earlier attempt"] = verdict.reason_code
  # (c) a replayed presentation of an earlier request, offered for a NEW offer: the challenge covers the first offer's nonce and request
  new_offer = gate.make_a_credential_offer_for_one_agent()
  verdict = gate.issue_a_credential_if_the_request_is_covered(fresh_challenge_wire_text=new_offer.fresh_challenge_wire_text, credential_request_text=asked.credential_request_text, presentation=asked.presentation,
                                                              attribute_raw_values=attributes_for_a_refused_request(), challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
  require_that(not verdict.is_issued and verdict.reason_code == "challenge_mismatch", "(c) a presentation replayed for a new offer", str(verdict[:2]))
  refusals["a presentation replayed for a new offer"] = verdict.reason_code
  # (d) an offer that this issuer never made, and a request that is not a text
  verdict = gate.issue_a_credential_if_the_request_is_covered(fresh_challenge_wire_text=NEVER_ISSUED_FRESH_CHALLENGE_WIRE_TEXT, credential_request_text=asked.credential_request_text, presentation=asked.presentation,
                                                              attribute_raw_values=attributes_for_a_refused_request(), challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
  require_that(not verdict.is_issued and verdict.reason_code == "offer_unknown", "(d) an offer that this issuer never made", str(verdict[:2]))
  refusals["an offer that this issuer never made"] = verdict.reason_code
  another_offer = gate.make_a_credential_offer_for_one_agent()
  verdict = gate.issue_a_credential_if_the_request_is_covered(fresh_challenge_wire_text=another_offer.fresh_challenge_wire_text, credential_request_text=None, presentation=asked.presentation,
                                                              attribute_raw_values=attributes_for_a_refused_request(), challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
  require_that(not verdict.is_issued and verdict.reason_code == "credential_request_malformed", "(d) a request that is not a text", str(verdict[:2]))
  refusals["a request that is not a text"] = verdict.reason_code
  # (e) an agent that is not on the list: the honest wallet refuses to make the presentation; a wallet with a list of ANOTHER publisher is refused by the issuer
  not_listed_secret = phase7_helpers.derive_the_test_secrets_of_a_group_of_people("phase7-r10-not-on-the-list", 1)[0]
  unlisted_offer = gate.make_a_credential_offer_for_one_agent()
  try:
    R10.create_the_request_and_the_presentation_that_ask_for_a_credential(
      offer=unlisted_offer, issuer_public_record=issuer.current_public_record(), link_secret_text=other_link_secret, entropy_text="unlisted", issuer_origin=origin,
      **{**agent_arguments(world.agents_world, 0), "secret_scalar": not_listed_secret})
  except R10.SameSubjectRefused as problem:
    refusals["an agent that is not on the list (the wallet refuses)"] = problem.reason_code
    require_that(problem.reason_code == "entry_not_on_the_list", "(e) the wallet of an agent that is not on the list refuses with the code of R1", problem.reason_code)
  else:
    raise AssertionError("(e) a wallet whose secret is not on the list made a presentation")
  other_world = load_or_build_test_world("phase7_other_publisher", 100, "phase7-other-list", 1, NOW - 3600)
  _offer_e, _asked_e, verdict = ask_for_a_credential(world, gate, origin, issuer, 11, other_link_secret, attributes_for_a_refused_request(), agents_world=other_world, entropy_text="other-publisher")
  require_that(not verdict.is_issued and verdict.reason_code == "root_not_trusted", "(e) a wallet with the list of another publisher is refused by the issuer", str(verdict[:2]))
  refusals["a wallet with the list of another publisher"] = verdict.reason_code
  # (f) a second request of the same nickname for the same credential definition (wallet A asked for insurance in check 2)
  _offer_f, _asked_f, verdict = ask_for_a_credential(world, gate, origin, issuer, POSITION_OF_A, world.link_secret_of_a, attributes_for_a_refused_request(), entropy_text="second-time")
  require_that(not verdict.is_issued and verdict.reason_code == "credential_already_issued_to_this_agent" and verdict.agent_nickname_wire_text is not None, "(f) a second request of the same nickname", str(verdict[:2]))
  refusals["a second request of the same nickname for the same credential definition"] = verdict.reason_code
  # (g) a request that the library itself refuses to issue for: a request made for the REGULATOR's offer and definition, covered by a perfectly good R1 presentation for the INSURER's offer. The covering
  # presentation is made with the same function that an honest wallet uses (the challenge function of R10 and the R1 recipe), the request is the library's own, so the issuer's own checks pass and only the
  # library refuses; the nickname is NOT recorded (the same agent gets its credential below).
  insurer_offer = gate.make_a_credential_offer_for_one_agent()
  regulator_offer = world.regulator_gate.make_a_credential_offer_for_one_agent()
  request_for_the_regulator_text, _metadata_for_the_regulator = world.library.create_a_credential_request(
    credential_definition_text=world.regulator.current_public_record().credential_definition_text, link_secret_text=other_link_secret, link_secret_name_text="default",
    credential_offer_text=regulator_offer.credential_offer_text, entropy_text="for-the-regulator")
  covering_challenge = R10.make_the_challenge_that_covers_a_credential_request(
    insurer_offer.fresh_challenge_wire_text, world.library.read_the_nonce_of_a_credential_offer(insurer_offer.credential_offer_text), request_for_the_regulator_text)
  covering_presentation = R10.SCOPED_NICKNAME_RECIPE.create_scoped_nickname_presentation(
    relying_party_origin=origin, nickname_period="credential-issuance", challenge=covering_challenge, **agent_arguments(world.agents_world, POSITION_OF_AN_AGENT_FOR_THE_REFUSALS))
  verdict = gate.issue_a_credential_if_the_request_is_covered(fresh_challenge_wire_text=insurer_offer.fresh_challenge_wire_text, credential_request_text=request_for_the_regulator_text,
                                                              presentation=covering_presentation, attribute_raw_values=attributes_for_a_refused_request(),
                                                              challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
  require_that(not verdict.is_issued and str(verdict.reason_code).startswith("credential_request_refused_by_the_library:") and verdict.credential_text is None,
               "(g) a request made for another issuer's offer and definition is refused by the library at issuance", str(verdict[:2]))
  refusals["a request made for another issuer's offer and definition (covered by a good presentation)"] = verdict.reason_code
  # the wallet side of the same mistake: the library does not even make a request that mixes the regulator's definition with the insurer's offer
  try:
    world.library.create_a_credential_request(credential_definition_text=world.regulator.current_public_record().credential_definition_text, link_secret_text=other_link_secret,
                                              link_secret_name_text="default", credential_offer_text=gate.make_a_credential_offer_for_one_agent().credential_offer_text, entropy_text="mixed")
  except ADAPTER.CredentialLibraryRefused as problem:
    refusals["a request that mixes the regulator's definition with the insurer's offer (the library refuses to make it)"] = problem.reason_code
  else:
    raise AssertionError("(g) the library made a request that mixes the definition of one issuer with the offer of another")
  # no refusal issued anything; the agent of the refusals (position 10) never got a credential and can still get one with a proper request
  require_that(gate.get_the_number_of_credentials_issued() == issued_before, "no refusal issued a credential", f"{issued_before} then {gate.get_the_number_of_credentials_issued()}")
  _offer_h, _asked_h, verdict = ask_for_a_credential(world, gate, origin, issuer, POSITION_OF_AN_AGENT_FOR_THE_REFUSALS, other_link_secret,
                                                     {"coverage_amount": "2000000", "valid_until": "20271231", "license_number": "LIC-C-1"}, entropy_text="proper")
  require_that(verdict.is_issued, "after the refusals the same agent gets its credential with a proper request (no refusal burned its right)", str(verdict[:2]))
  world.number_of_issuances_expected += 1
  evidence["check_3"] = {"refusals": refusals}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 4

def run_check_4_one_subject_behind_two_credentials(evidence: Dict[str, Any]) -> None:
  print_check_banner(4, "one subject behind two credentials: each subject alone is accepted, a mixture of two subjects is refused")
  world = get_the_world()
  if "insurance of A" not in world.credentials:
    run_check_2_issuance_bound_to_an_airs_presentation({})
  verifier = make_the_verifier(world)
  results: Dict[str, Any] = {}
  accepted_cases = [("subject A, R1 form", ["insurance of A", "licence of A"], world.link_secret_of_a, POSITION_OF_A, "scoped-nickname"),
                    ("subject B, R1 form", ["insurance of B", "licence of B"], world.link_secret_of_b, POSITION_OF_B, "scoped-nickname"),
                    ("subject A, R2 form", ["insurance of A", "licence of A"], world.link_secret_of_a, POSITION_OF_A, "list-membership")]
  nicknames: Dict[str, Optional[str]] = {}
  for label, credential_labels, link_secret_text, position, form in accepted_cases:
    presentation, fresh = make_a_same_subject_presentation(world, verifier, [world.credentials[name] for name in credential_labels], link_secret_text, position, form)
    verdict = verify_a_same_subject_presentation(verifier, presentation, fresh)
    require_that(verdict.is_accepted and verdict.reason_code is None, f"{label}: accepted", str(verdict))
    require_that((verdict.agent_nickname_wire_text is None) == (form == "list-membership"), f"{label}: a nickname in the R1 form and none in the R2 form", str(verdict))
    nicknames[label] = verdict.agent_nickname_wire_text
    results[label] = "accepted"
  require_that(nicknames["subject A, R1 form"] != nicknames["subject B, R1 form"], "two subjects have two nicknames")
  # the mixture: A's insurance with B's licence, with either link secret
  for label, link_secret_text in (("the link secret of A", world.link_secret_of_a), ("the link secret of B", world.link_secret_of_b)):
    presentation, fresh = make_a_same_subject_presentation(world, verifier, [world.credentials["insurance of A"], world.credentials["licence of B"]], link_secret_text, POSITION_OF_A)
    verdict = verify_a_same_subject_presentation(verifier, presentation, fresh)
    require_that(not verdict.is_accepted and verdict.reason_code == "credential_proof_invalid", f"a mixture of the credentials of two subjects with {label}", str(verdict))
    results[f"a mixture with {label}"] = verdict.reason_code
  # the R10 functions work for exactly two credentials
  one_slot = R9.QualificationRequirement(slots=(make_the_requirement(world).slots[0],), maximum_age_of_a_status_list_in_seconds=86400)
  try:
    R10.create_a_same_subject_presentation(requirement=one_slot, issuer_public_records=world.public_records(), credential_texts_of_the_wallet=[world.credentials["insurance of A"]], link_secret_text=world.link_secret_of_a,
                                           fresh_challenge_wire_text_of_the_verifier=NEVER_ISSUED_FRESH_CHALLENGE_WIRE_TEXT, form_of_the_agent_presentation="scoped-nickname", verifier_origin=VERIFIER_ORIGIN,
                                           **agent_arguments(world.agents_world, POSITION_OF_A))
  except R10.SameSubjectRefused as problem:
    require_that(problem.reason_code == "requirement_is_not_about_two_credentials", "a one-slot requirement is refused by the R10 wallet function", problem.reason_code)
  else:
    raise AssertionError("a one-slot requirement was accepted by the R10 wallet function")
  try:
    R10.verify_a_same_subject_presentation(requirement=one_slot, presentation={}, issuer_public_records=world.public_records(), fresh_challenge_wire_text=NEVER_ISSUED_FRESH_CHALLENGE_WIRE_TEXT,
                                           verifier_origin=VERIFIER_ORIGIN, nickname_period="hidden-qualification", trusted_signed_list_roots=world.trusted_roots)
  except R10.SameSubjectRefused as problem:
    require_that(problem.reason_code == "requirement_is_not_about_two_credentials", "a one-slot requirement is refused by the R10 verifier function", problem.reason_code)
  else:
    raise AssertionError("a one-slot requirement was accepted by the R10 verifier function")
  evidence["check_4"] = results
  _STATE["two_credential_presentation"] = make_a_same_subject_presentation(world, verifier, [world.credentials["insurance of A"], world.credentials["licence of A"]], world.link_secret_of_a, POSITION_OF_A)
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 5

def run_check_5_nothing_private_in_the_text(evidence: Dict[str, Any]) -> None:
  print_check_banner(5, "nothing private in the texts of the issuance and of the two-credential presentation")
  world = get_the_world()
  if "two_credential_presentation" not in _STATE:
    run_check_4_one_subject_behind_two_credentials({})
  presentation, fresh = _STATE["two_credential_presentation"]
  secrets: List[Tuple[str, str, bool]] = []
  for name, link_secret_text in (("A", world.link_secret_of_a), ("B", world.link_secret_of_b)):
    secrets.append((f"the link secret of {name}", link_secret_text, True))
  for position in (POSITION_OF_A, POSITION_OF_B, POSITION_OF_THE_BORROWER):
    secret_scalar = world.agents_world.secrets_by_position[position]
    secrets.append((f"the secret of the agent at {position}, decimal", str(secret_scalar), True))
    secrets.append((f"the secret of the agent at {position}, hexadecimal", format(secret_scalar, "x"), True))
  values: List[Tuple[str, str, bool]] = []
  for attributes in (ATTRIBUTES_OF_A_INSURANCE, ATTRIBUTES_OF_B_INSURANCE, ATTRIBUTES_OF_A_LICENCE, ATTRIBUTES_OF_B_LICENCE):
    for name, value in attributes.items():
      is_a_number = value.isdigit()
      values.append((f"the value of {name} ({value})", value, is_a_number))
  # the values 20271231 and 20270630 are dates that the verifier's own request does not contain; the amounts are private
  forms = secrets + values
  import re

  def hits(text: str) -> List[str]:
    found: List[str] = []
    for label, form, is_a_number_form in forms:
      if is_a_number_form:
        character_class = "0-9a-fA-F" if any(character in "abcdefABCDEF" for character in form) else "0-9"
        if re.search(rf"(?<![{character_class}]){re.escape(form)}(?![{character_class}])", text) is not None:
          found.append(label)
      elif form in text:
        found.append(label)
    return found

  texts_to_scan = [("the credential presentation", presentation["credential_presentation_text"]), ("the request answered", presentation["request_answered_text"]),
                   ("the whole two-credential presentation", json.dumps(presentation, sort_keys=True))] + [(f"a text of the issuance number {index}", text) for index, text in enumerate(world.texts_of_the_issuance)]
  for description, text in texts_to_scan:
    found = hits(text)
    # the two-credential presentation proves `licensed_until >= today` and `valid_until >= today` for dates of the future; the private VALUES must not be written (the dates of the verifier's request are today's)
    require_that(not found, f"{description} holds no private value", str(found))
  planted = json.dumps(presentation, sort_keys=True) + ' "planted": "LIC-A-1" "5000000" '
  require_that(len(hits(planted)) >= 2, "the scanner finds a license number and an amount planted into a real text", str(hits(planted)))
  evidence["check_5"] = {"texts_scanned": len(texts_to_scan), "forms_scanned": len(forms)}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 6

def run_check_6_what_it_does_not_do_a_lender_can_answer_for_a_borrower(evidence: Dict[str, Any]) -> None:
  print_check_banner(6, "what it does not do, shown: a lender's credentials and link secret used by a borrower are accepted; the link secret is the only tie")
  world = get_the_world()
  if "insurance of A" not in world.credentials:
    run_check_2_issuance_bound_to_an_airs_presentation({})
  verifier = make_the_verifier(world)
  lenders_credentials = [world.credentials["insurance of A"], world.credentials["licence of A"]]
  presentation, fresh = make_a_same_subject_presentation(world, verifier, lenders_credentials, world.link_secret_of_a, POSITION_OF_THE_BORROWER)
  verdict = verify_a_same_subject_presentation(verifier, presentation, fresh)
  require_that(verdict.is_accepted, "THE LIMIT: a borrower with the lender's credentials and link secret is accepted", str(verdict))
  lender_presentation, lender_fresh = make_a_same_subject_presentation(world, verifier, lenders_credentials, world.link_secret_of_a, POSITION_OF_A)
  lender_verdict = verify_a_same_subject_presentation(verifier, lender_presentation, lender_fresh)
  require_that(lender_verdict.is_accepted and lender_verdict.agent_nickname_wire_text != verdict.agent_nickname_wire_text, "the borrower is accepted under its OWN nickname, not the lender's",
               f"{verdict.agent_nickname_wire_text} {lender_verdict.agent_nickname_wire_text}")
  borrowers_own_link_secret = world.library.create_a_link_secret()
  without_the_link_secret, fresh_without = make_a_same_subject_presentation(world, verifier, lenders_credentials, borrowers_own_link_secret, POSITION_OF_THE_BORROWER)
  verdict_without = verify_a_same_subject_presentation(verifier, without_the_link_secret, fresh_without)
  require_that(not verdict_without.is_accepted and verdict_without.reason_code == "credential_proof_invalid", "the borrower with the lender's credentials but ITS OWN link secret is refused: the only tie is the link secret",
               str(verdict_without))
  evidence["check_6"] = {"borrower_accepted_with_the_lenders_credentials_and_link_secret": True, "borrower_with_its_own_link_secret": verdict_without.reason_code,
                         "borrower_nickname_wire_text": verdict.agent_nickname_wire_text, "lender_nickname_wire_text": lender_verdict.agent_nickname_wire_text}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 7

def run_check_7_negative_controls(evidence: Dict[str, Any]) -> None:
  print_check_banner(7, "negative controls: the issuance challenge and the requirement of two credentials")
  world = get_the_world()
  fresh_a, fresh_b = "0x" + "01" * 31 + "02", "0x" + "01" * 31 + "03"
  base = R10.make_the_challenge_that_covers_a_credential_request(fresh_a, "123456", "request text")
  require_that(base == oracle_issuance_challenge(fresh_a, "123456", "request text"), "the issuance challenge equals this file's formula")
  variants = {base, R10.make_the_challenge_that_covers_a_credential_request(fresh_b, "123456", "request text"), R10.make_the_challenge_that_covers_a_credential_request(fresh_a, "123457", "request text"),
              R10.make_the_challenge_that_covers_a_credential_request(fresh_a, "123456", "request text2")}
  require_that(len(variants) == 4, "the issuance challenge changes with the fresh challenge, the offer's nonce and the request")
  # The three rows after the first four were added by the strengthening of this gate (2026-12-17): `str.isdigit` is true for a superscript two and for the digits of other scripts, and a text that holds a
  # lone surrogate cannot be written as UTF-8; the module of R10 let both raise a UnicodeEncodeError instead of refusing them (a hostile request reaches an issuer as text out of a JSON document).
  rows_of_the_negative_controls_of_the_challenge = (
    ("an offer nonce that is not a decimal text", (fresh_a, "12a", "request text")), ("an empty request", (fresh_a, "123456", "")), ("a request that is not a text", (fresh_a, "123456", None)),
    ("an offer nonce that is not a text", (fresh_a, 123456, "request text")), ("an offer nonce of a superscript two (a digit for `str.isdigit`, not a decimal digit)", (fresh_a, "\u00b2", "request text")),
    ("an offer nonce of Arabic-Indic digits", (fresh_a, "\u0661\u0662\u0663", "request text")), ("a request that holds a lone surrogate", (fresh_a, "123456", "\ud800")))
  for description, arguments in rows_of_the_negative_controls_of_the_challenge:
    expect_this_refusal_of_r10(lambda arguments=arguments: R10.make_the_challenge_that_covers_a_credential_request(*arguments), "credential_request_malformed", description)
  slot_one = R9.CredentialSlotRequirement("first", ("id-1",), (("coverage_amount", 5),), None, False)
  slot_two = R9.CredentialSlotRequirement("second", ("id-2",), (("licence_number", 5),), None, False)
  slot_three = R9.CredentialSlotRequirement("third", ("id-3",), (("something", 5),), None, False)
  slot_overlapping = R9.CredentialSlotRequirement("fourth", ("id-1",), (("other_thing", 5),), None, False)
  for description, build in (("one slot", lambda: R10.make_the_requirement_of_two_credentials_about_one_subject(first_slot=slot_one, second_slot=None, maximum_age_of_a_status_list_in_seconds=86400)),
                             ("two slots that trust one definition", lambda: R10.make_the_requirement_of_two_credentials_about_one_subject(first_slot=slot_one, second_slot=slot_overlapping, maximum_age_of_a_status_list_in_seconds=86400)),
                             ("a maximum age of zero", lambda: R10.make_the_requirement_of_two_credentials_about_one_subject(first_slot=slot_one, second_slot=slot_two, maximum_age_of_a_status_list_in_seconds=0))):
    try:
      build()
    except R9.HiddenQualificationRefused as problem:
      require_that(problem.reason_code == "requirement_malformed", f"{description}: the requirement is refused as malformed", problem.reason_code)
    else:
      raise AssertionError(f"{description}: accepted")
  good = R10.make_the_requirement_of_two_credentials_about_one_subject(first_slot=slot_one, second_slot=slot_two, maximum_age_of_a_status_list_in_seconds=86400)
  require_that(len(good.slots) == 2, "two disjoint slots make a requirement of two credentials")
  three = R9.QualificationRequirement(slots=(slot_one, slot_two, slot_three), maximum_age_of_a_status_list_in_seconds=86400)
  try:
    R10.create_a_same_subject_presentation(requirement=three, issuer_public_records=[], credential_texts_of_the_wallet=[], link_secret_text="1", fresh_challenge_wire_text_of_the_verifier=fresh_a,
                                           form_of_the_agent_presentation="scoped-nickname", verifier_origin=VERIFIER_ORIGIN, **agent_arguments(world.agents_world, POSITION_OF_A))
  except R10.SameSubjectRefused as problem:
    require_that(problem.reason_code == "requirement_is_not_about_two_credentials", "a three-slot requirement is refused by the R10 wallet function", problem.reason_code)
  else:
    raise AssertionError("a three-slot requirement was accepted by the R10 wallet function")
  evidence["check_7"] = {"negative_controls": len(rows_of_the_negative_controls_of_the_challenge) + 3 + 1}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 8

# The limit of an issuer on the text of a credential request, in OCTETS: typed here, never read from the module that is tested
MAXIMUM_OCTETS_OF_A_CREDENTIAL_REQUEST_TEXT_AS_TYPED_BY_THIS_GATE = 40000


def run_check_8_the_refusals_that_the_module_passes_on_and_the_limits_of_the_issuer(evidence: Dict[str, Any]) -> None:
  print_check_banner(8, "every refusal that the module passes on, the limits of a request in octets, a library that cannot read the nonce, the text of the issuer")
  world = get_the_world()
  if "insurance of A" not in world.credentials:
    run_check_2_issuance_bound_to_an_airs_presentation({})
  gate, origin, issuer = world.insurer_gate, INSURER_ORIGIN, world.insurer
  issued_before = gate.get_the_number_of_credentials_issued()
  link_secret_of_the_refusals = world.library.create_a_link_secret()
  attributes_that_must_never_be_issued = {"coverage_amount": "9000000", "valid_until": "20271231", "license_number": "LIC-NEVER"}

  # (a) the wallet function of R10 passes on each refusal of R9 as a refusal of R10 with the reason code AND the message of R9 (three refusals that the wallet makes before any zero-knowledge proof)
  verifier = make_the_verifier(world)
  both_credentials = [world.credentials["insurance of A"], world.credentials["licence of A"]]
  secret_that_is_not_on_the_list = phase7_helpers.derive_the_test_secrets_of_a_group_of_people("phase7-r10-not-on-the-list", 1)[0]
  fresh_challenge_of_the_verifier = verifier.issue_a_fresh_challenge_for_one_request()
  arguments_of_every_row_of_the_wallet = dict(requirement=verifier.requirement, issuer_public_records=verifier.get_the_issuer_public_records(), link_secret_text=world.link_secret_of_a,
                                              form_of_the_agent_presentation="scoped-nickname", verifier_origin=VERIFIER_ORIGIN)
  rows_of_the_wallet = (
    ("a fresh challenge that is not a challenge", "fresh_challenge_malformed",
     dict(credential_texts_of_the_wallet=both_credentials, fresh_challenge_wire_text_of_the_verifier="not a challenge", **agent_arguments(world.agents_world, POSITION_OF_A))),
    ("a wallet that holds the insurance and no licence (no credential of the issuer that the licence slot trusts)", "issuer_not_trusted",
     dict(credential_texts_of_the_wallet=[world.credentials["insurance of A"]], fresh_challenge_wire_text_of_the_verifier=fresh_challenge_of_the_verifier, **agent_arguments(world.agents_world, POSITION_OF_A))),
    ("a wallet that holds no credential at all", "no_credential_in_the_wallet",
     dict(credential_texts_of_the_wallet=[], fresh_challenge_wire_text_of_the_verifier=fresh_challenge_of_the_verifier, **agent_arguments(world.agents_world, POSITION_OF_A))),
    ("an agent whose secret is not on the list", "entry_not_on_the_list",
     dict(credential_texts_of_the_wallet=both_credentials, fresh_challenge_wire_text_of_the_verifier=fresh_challenge_of_the_verifier, **{**agent_arguments(world.agents_world, 0), "secret_scalar": secret_that_is_not_on_the_list})))
  for description, expected_reason_code, arguments_of_the_row in rows_of_the_wallet:
    try:
      R9.create_a_hidden_qualification_presentation(**arguments_of_every_row_of_the_wallet, **arguments_of_the_row)
    except R9.HiddenQualificationRefused as refusal_of_r9:
      reason_code_of_r9, message_of_r9 = refusal_of_r9.reason_code, refusal_of_r9.safe_message   # (the name of an `except` clause does not outlive the clause)
    else:
      raise AssertionError(f"{description}: R9 did not refuse, so the row proves nothing about R10")
    require_that(reason_code_of_r9 == expected_reason_code, f"{description}: R9 itself refuses with {expected_reason_code}", reason_code_of_r9)
    refusal_of_r10 = expect_this_refusal_of_r10(lambda arguments_of_the_row=arguments_of_the_row: R10.create_a_same_subject_presentation(**arguments_of_every_row_of_the_wallet, **arguments_of_the_row),
                                                expected_reason_code, f"{description}: the wallet function of R10")
    require_that(refusal_of_r10.safe_message == message_of_r9 and message_of_r9 != "", f"{description}: the message of R9 is passed on", refusal_of_r10.safe_message)

  # (b) the wallet function that asks for a credential: a library that cannot read the offer is a refusal of R10 with the code of the library; the unlisted agent is a refusal with the code of R1
  covered_offer = gate.make_a_credential_offer_for_one_agent()
  broken_offer = R10.IssuanceOffer("this is not a JSON text", covered_offer.fresh_challenge_wire_text)
  expect_this_refusal_of_r10(lambda: R10.create_the_request_and_the_presentation_that_ask_for_a_credential(
    offer=broken_offer, issuer_public_record=issuer.current_public_record(), link_secret_text=link_secret_of_the_refusals, entropy_text="broken-offer", issuer_origin=origin,
    **agent_arguments(world.agents_world, POSITION_OF_AN_AGENT_FOR_THE_REFUSALS)), "input_malformed", "a wallet that is given an offer that is not a JSON text")
  expect_this_refusal_of_r10(lambda: R10.process_an_issued_credential_in_the_wallet(
    credential_text="this is not a JSON text", credential_request_metadata_text="{}", link_secret_text=link_secret_of_the_refusals, issuer_public_record=issuer.current_public_record()),
    "credential_library_refused", "a wallet that is given a credential that is not a JSON text (the library refuses it, measured: the adapter does not read it first)", ("linked library",))

  # (c) the issuer and the size of a request, in octets: one real presentation that covers another request is used for every row, so a request that passes the size check is refused LATER, as
  # `challenge_mismatch` (a presentation that covers another request), and a request that does not pass is refused as `credential_request_malformed`, before the presentation is looked at
  asked = R10.create_the_request_and_the_presentation_that_ask_for_a_credential(
    offer=covered_offer, issuer_public_record=issuer.current_public_record(), link_secret_text=link_secret_of_the_refusals, entropy_text="covered", issuer_origin=origin,
    **agent_arguments(world.agents_world, POSITION_OF_AN_AGENT_FOR_THE_REFUSALS))
  verdict_of_a_malformed_request = R10.IssuanceVerdict(False, "credential_request_malformed", None, None)
  verdict_of_a_request_that_is_not_the_one_covered = R10.IssuanceVerdict(False, "challenge_mismatch", None, None)
  maximum_octets = MAXIMUM_OCTETS_OF_A_CREDENTIAL_REQUEST_TEXT_AS_TYPED_BY_THIS_GATE
  rows_of_the_size_of_a_request = (
    ("one octet", "a", verdict_of_a_request_that_is_not_the_one_covered),
    ("the longest request: 40000 octets of ASCII", "a" * maximum_octets, verdict_of_a_request_that_is_not_the_one_covered),
    ("one octet too many: 40001 octets of ASCII", "a" * (maximum_octets + 1), verdict_of_a_malformed_request),
    ("20000 characters of 2 octets each: exactly 40000 octets", "\u00e9" * (maximum_octets // 2), verdict_of_a_request_that_is_not_the_one_covered),
    ("20001 characters of 2 octets each: 40002 octets (fewer characters than the limit: the limit is in octets)", "\u00e9" * (maximum_octets // 2 + 1), verdict_of_a_malformed_request),
    ("an empty request", "", verdict_of_a_malformed_request),
    ("a request that holds a lone surrogate (a JSON text can carry one and it cannot be written as UTF-8)", "\ud800", verdict_of_a_malformed_request),
    ("a request of bytes", b"abc", verdict_of_a_malformed_request), ("a request that is a number", 5, verdict_of_a_malformed_request), ("a request that is None", None, verdict_of_a_malformed_request))
  for description, request_text, expected_verdict in rows_of_the_size_of_a_request:
    offer = gate.make_a_credential_offer_for_one_agent()
    try:
      verdict = gate.issue_a_credential_if_the_request_is_covered(fresh_challenge_wire_text=offer.fresh_challenge_wire_text, credential_request_text=request_text, presentation=asked.presentation,
                                                                  attribute_raw_values=attributes_that_must_never_be_issued, challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
    except Exception as other_problem:  # noqa: BLE001  (the issuer must answer with a verdict, whatever the text)
      raise AssertionError(f"{description}: the issuer raised {type(other_problem).__name__} instead of giving a verdict: {str(other_problem)[:200]}") from other_problem
    require_that(verdict == expected_verdict, f"{description}: the verdict", str(verdict))
  # a malformed request spends its offer, like every other try
  offer = gate.make_a_credential_offer_for_one_agent()
  gate.issue_a_credential_if_the_request_is_covered(fresh_challenge_wire_text=offer.fresh_challenge_wire_text, credential_request_text="", presentation=asked.presentation,
                                                    attribute_raw_values=attributes_that_must_never_be_issued, challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
  verdict = gate.issue_a_credential_if_the_request_is_covered(fresh_challenge_wire_text=offer.fresh_challenge_wire_text, credential_request_text="a", presentation=asked.presentation,
                                                              attribute_raw_values=attributes_that_must_never_be_issued, challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
  require_that(verdict == R10.IssuanceVerdict(False, "offer_unknown", None, None), "an offer that a malformed request used is spent", str(verdict))
  # a fresh challenge that is not a text of a known offer, of any type, is `offer_unknown` and never an exception
  rows_of_the_odd_fresh_challenges = (("a list (it cannot be a key of a dictionary)", ["a"]), ("None", None), ("a number", 12345), ("an empty text", ""), ("bytes", b"abc"))
  for description, odd_fresh_challenge in rows_of_the_odd_fresh_challenges:
    try:
      verdict = gate.issue_a_credential_if_the_request_is_covered(fresh_challenge_wire_text=odd_fresh_challenge, credential_request_text=asked.credential_request_text, presentation=asked.presentation,
                                                                  attribute_raw_values=attributes_that_must_never_be_issued, challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
    except Exception as other_problem:  # noqa: BLE001
      raise AssertionError(f"{description}: the issuer raised {type(other_problem).__name__} instead of giving a verdict: {str(other_problem)[:200]}") from other_problem
    require_that(verdict == R10.IssuanceVerdict(False, "offer_unknown", None, None), f"a fresh challenge that is {description}: `offer_unknown`", str(verdict))

  # (d) an issuer whose library cannot read the nonce of its own offer: no issuer reaches this branch with the real library, whose offers are always readable, so ONE read-only method is replaced
  class LibraryThatCannotReadTheNonceOfAnOffer(ADAPTER.AnonCredsVersion_0_2_3_CredentialLibrary):
    """A test double of ONE read-only method: the library refuses to read the nonce of the offer."""

    def read_the_nonce_of_a_credential_offer(self, credential_offer_text: str) -> str:
      raise ADAPTER.CredentialLibraryRefused("input_malformed", "this test double refuses")

  def make_a_library_that_gives_this_nonce(nonce: Any) -> Any:
    class LibraryThatGivesAChosenNonce(ADAPTER.AnonCredsVersion_0_2_3_CredentialLibrary):
      """A test double of ONE read-only method: the library reads the nonce that the test chose, whatever the offer."""

      def read_the_nonce_of_a_credential_offer(self, credential_offer_text: str) -> Any:
        return nonce

    return LibraryThatGivesAChosenNonce()

  rows_of_the_libraries_that_cannot_give_a_nonce = (
    ("a library that refuses to read the nonce", LibraryThatCannotReadTheNonceOfAnOffer()), ("a library that gives a nonce with a letter", make_a_library_that_gives_this_nonce("12a")),
    ("a library that gives a nonce of a superscript two", make_a_library_that_gives_this_nonce("\u00b2")), ("a library that gives a nonce that is a number", make_a_library_that_gives_this_nonce(12345)),
    ("a library that gives an empty nonce", make_a_library_that_gives_this_nonce("")))
  for description, library_double in rows_of_the_libraries_that_cannot_give_a_nonce:
    gate_with_the_double = R10.IssuerThatBindsIssuanceToAnAgentsListPresentation(issuer=issuer, issuer_origin=origin, trusted_signed_list_roots=world.trusted_roots, credential_library=library_double)
    offer = gate_with_the_double.make_a_credential_offer_for_one_agent()
    try:
      verdict = gate_with_the_double.issue_a_credential_if_the_request_is_covered(
        fresh_challenge_wire_text=offer.fresh_challenge_wire_text, credential_request_text="a request", presentation=asked.presentation, attribute_raw_values=attributes_that_must_never_be_issued,
        challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
    except Exception as other_problem:  # noqa: BLE001
      raise AssertionError(f"{description}: the issuer raised {type(other_problem).__name__} instead of giving a verdict: {str(other_problem)[:200]}") from other_problem
    require_that(verdict == verdict_of_a_malformed_request, f"{description}: the verdict", str(verdict))
    require_that(gate_with_the_double.get_the_number_of_credentials_issued() == 0, f"{description}: nothing was issued")
    verdict_with_the_spent_offer = gate_with_the_double.issue_a_credential_if_the_request_is_covered(
      fresh_challenge_wire_text=offer.fresh_challenge_wire_text, credential_request_text="a request", presentation=asked.presentation, attribute_raw_values=attributes_that_must_never_be_issued,
      challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
    require_that(verdict_with_the_spent_offer == R10.IssuanceVerdict(False, "offer_unknown", None, None), f"{description}: the offer is spent", str(verdict_with_the_spent_offer))

  # (e) THE RULE "ONE CREDENTIAL FOR EACH NICKNAME" HOLDS WHEN TWO REQUESTS OF ONE AGENT ARRIVE TOGETHER ("Thread-safe" is a claim of the module). The agent at position 9 makes two requests for two offers of
  # one issuer (the same wallet, the same nickname); the first request that reaches the issuance of the library is held there (an issuer double that waits), and the other request, which has verified its
  # presentation in the meantime, must wait at the lock of the issuer and then be refused as `credential_already_issued_to_this_agent`; the library must have been asked to issue ONCE
  class IssuerThatWaitsInsideTheIssuance:
    """A test double of the issuer behind a gate: it makes its offers with the real issuer and, when it is asked to issue, says that it is inside, counts, and waits until it is let go (then issues for real)."""

    def __init__(self, real_issuer: Any) -> None:
      self._real_issuer = real_issuer
      self._counter_lock = threading.Lock()
      self.number_of_calls_to_issue = 0
      self.largest_number_of_calls_inside_at_one_time = 0
      self._number_of_calls_inside_now = 0
      self.somebody_is_inside = threading.Event()
      self.let_go = threading.Event()

    def make_a_credential_offer(self) -> str:
      return self._real_issuer.make_a_credential_offer()

    def issue_a_credential(self, **arguments: Any) -> str:
      with self._counter_lock:
        self.number_of_calls_to_issue += 1
        self._number_of_calls_inside_now += 1
        self.largest_number_of_calls_inside_at_one_time = max(self.largest_number_of_calls_inside_at_one_time, self._number_of_calls_inside_now)
      self.somebody_is_inside.set()
      self.let_go.wait(timeout=120)
      try:
        return self._real_issuer.issue_a_credential(**arguments)
      finally:
        with self._counter_lock:
          self._number_of_calls_inside_now -= 1

  waiting_issuer = IssuerThatWaitsInsideTheIssuance(issuer)
  gate_of_the_race = R10.IssuerThatBindsIssuanceToAnAgentsListPresentation(issuer=waiting_issuer, issuer_origin=origin, trusted_signed_list_roots=world.trusted_roots)
  offers_of_the_race = [gate_of_the_race.make_a_credential_offer_for_one_agent() for _ in range(2)]
  requests_of_the_race = [R10.create_the_request_and_the_presentation_that_ask_for_a_credential(
    offer=offer_of_the_race, issuer_public_record=issuer.current_public_record(), link_secret_text=link_secret_of_the_refusals, entropy_text=f"race-{number}", issuer_origin=origin,
    **agent_arguments(world.agents_world, POSITION_OF_AN_AGENT_THAT_ASKS_TWICE)) for number, offer_of_the_race in enumerate(offers_of_the_race)]
  require_that(requests_of_the_race[0].presentation["nickname"] == requests_of_the_race[1].presentation["nickname"], "the two requests of the race are of one nickname")
  verdicts_of_the_race: List[Any] = [None, None]
  problems_of_the_threads: List[Any] = []

  def ask_for_the_credential_in_a_thread(number: int) -> None:
    try:
      verdicts_of_the_race[number] = gate_of_the_race.issue_a_credential_if_the_request_is_covered(
        fresh_challenge_wire_text=offers_of_the_race[number].fresh_challenge_wire_text, credential_request_text=requests_of_the_race[number].credential_request_text,
        presentation=requests_of_the_race[number].presentation, attribute_raw_values={"coverage_amount": "1000000", "valid_until": "20271231", "license_number": "LIC-RACE"},
        challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=NOW)
    except BaseException as problem_in_the_thread:  # noqa: BLE001  (said by the gate below, with the type)
      problems_of_the_threads.append(f"{type(problem_in_the_thread).__name__}: {str(problem_in_the_thread)[:200]}")

  threads_of_the_race = [threading.Thread(target=ask_for_the_credential_in_a_thread, args=(number,), daemon=True) for number in (0, 1)]
  try:
    for thread_of_the_race in threads_of_the_race:
      thread_of_the_race.start()
    require_that(waiting_issuer.somebody_is_inside.wait(timeout=180), "one of the two requests of the race reached the issuance")
    time.sleep(8)   # the other request verifies its presentation (about 1.5 s, more on a loaded machine) and must then wait at the lock of the issuer while the first one is inside the issuance
  finally:
    waiting_issuer.let_go.set()
  for thread_of_the_race in threads_of_the_race:
    thread_of_the_race.join(timeout=180)
  require_that(problems_of_the_threads == [] and all(verdict is not None for verdict in verdicts_of_the_race), "both requests of the race ended with a verdict", str(problems_of_the_threads))
  reasons_of_the_race = sorted(str(verdict.reason_code) for verdict in verdicts_of_the_race)
  require_that(sum(1 for verdict in verdicts_of_the_race if verdict.is_issued) == 1 and reasons_of_the_race == ["None", "credential_already_issued_to_this_agent"],
               "of two requests of one nickname that arrive together one is issued and the other is refused as `credential_already_issued_to_this_agent`", str(reasons_of_the_race))
  require_that(waiting_issuer.number_of_calls_to_issue == 1 and waiting_issuer.largest_number_of_calls_inside_at_one_time == 1,
               "the library was asked to issue once (the check and the record of the nickname and the issuance are one step under the lock)",
               f"{waiting_issuer.number_of_calls_to_issue} calls, {waiting_issuer.largest_number_of_calls_inside_at_one_time} inside at one time")
  require_that(gate_of_the_race.get_the_number_of_credentials_issued() == 1, "the issuer of the race counts one credential")

  # (f) an issuer is not made for something that is not an origin (the nickname of an agent at this issuer is made from the origin, so a wrong text would make a scope that no wallet can reach)
  for description, malformed_origin in (("an origin with a path", "https://insurer.example/path"), ("an origin that is not a text", None), ("an origin with another scheme", "ftp://insurer.example"),
                                        ("an empty origin", "")):
    try:
      R10.IssuerThatBindsIssuanceToAnAgentsListPresentation(issuer=issuer, issuer_origin=malformed_origin, trusted_signed_list_roots=world.trusted_roots)
    except ValueError:
      pass
    except Exception as other_problem:  # noqa: BLE001
      raise AssertionError(f"{description}: expected a ValueError, got {type(other_problem).__name__}: {str(other_problem)[:200]}") from other_problem
    else:
      raise AssertionError(f"{description}: an issuer was made for it")

  # (g) the text of the issuer shows its origin and the count and nothing else (an object that holds unspent offers and an issuer that holds keys)
  expected_text = f"IssuerThatBindsIssuanceToAnAgentsListPresentation(origin={origin!r}, credentials_issued={gate.get_the_number_of_credentials_issued()})"
  require_that(repr(gate) == expected_text, "the text of an issuer is its origin and the number of credentials issued", repr(gate))
  require_that(gate.get_the_number_of_credentials_issued() == issued_before, "no refusal of this check issued a credential", f"{issued_before} then {gate.get_the_number_of_credentials_issued()}")
  evidence["check_8"] = {"rows_of_the_wallet": len(rows_of_the_wallet), "rows_of_the_size_of_a_request": len(rows_of_the_size_of_a_request), "rows_of_the_odd_fresh_challenges": len(rows_of_the_odd_fresh_challenges),
                         "rows_of_the_libraries_that_cannot_give_a_nonce": len(rows_of_the_libraries_that_cannot_give_a_nonce), "malformed_origins_refused": 4,
                         "calls_to_issue_of_the_race_of_two_requests_of_one_agent": waiting_issuer.number_of_calls_to_issue}
  print("      PASS")


CHECKS = [
  ("the_linked_library_is_named_and_r10_does_not_import_it", lambda evidence: run_check_1_the_linked_library_is_named_and_r10_does_not_import_it(evidence)),
  ("issuance_bound_to_an_airs_presentation", lambda evidence: run_check_2_issuance_bound_to_an_airs_presentation(evidence)),
  ("the_issuance_refusals", lambda evidence: run_check_3_issuance_refusals(evidence)),
  ("one_subject_behind_two_credentials", lambda evidence: run_check_4_one_subject_behind_two_credentials(evidence)),
  ("nothing_private_in_the_text", lambda evidence: run_check_5_nothing_private_in_the_text(evidence)),
  ("what_it_does_not_do_a_lender_can_answer_for_a_borrower", lambda evidence: run_check_6_what_it_does_not_do_a_lender_can_answer_for_a_borrower(evidence)),
  ("negative_controls", lambda evidence: run_check_7_negative_controls(evidence)),
  ("the_refusals_that_the_module_passes_on_and_the_limits_of_the_issuer", lambda evidence: run_check_8_the_refusals_that_the_module_passes_on_and_the_limits_of_the_issuer(evidence)),
]


def main() -> int:
  started = time.time()
  evidence: Dict[str, Any] = {"gate": "C7.2", "checks_run": NUMBER_OF_CHECKS}
  for _name, run_check in CHECKS:
    run_check(evidence)
  evidence["seconds_whole_gate"] = round(time.time() - started, 1)
  toolchain.write_evidence_json("phase_c7_2_r10_same_subject", evidence)
  print("=== ALL PHASE 7 R10 SAME SUBJECT (C7.2) CHECKS PASS ===")
  return 0


if __name__ == "__main__":
  sys.exit(main())
