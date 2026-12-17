"""Helpers shared by the gates C7.1 (R9) and C7.2 (R10) and by their mutation meta-test: they build the AnonCreds world of the gates (issuers, wallets, credentials made through the library of this repository
and nothing else) and the presentations of a CHEATING wallet (a wallet that skips its own checks, built from the public pieces of the composition, so that the verifier's reason codes can be tested).

They never re-implement any part of the component under test (methodology rule: never bypass the component in its tests): the credentials, the requests, the nonces, the R1 and R2 presentations and the
verdicts all come from the recipe modules; the cheating wallet only changes an input before the library proves it, or the text that it claims to have answered.

Development tooling, not part of the released library.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

from phase2_test_world_builder import load_or_build_test_world  # noqa: E402
from phase7_gate_helpers import PHASE_7_WORLD_CLOCK_UNIX_SECONDS  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import trust_signed_list_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module  # noqa: E402

CREDENTIAL_LIBRARY_MODULE = load_recipe_module("r9-hidden-qualification", "anoncreds_credential_library_behind_our_own_interface")
HIDDEN_QUALIFICATION_RECIPE = load_recipe_module("r9-hidden-qualification", "hidden_qualification")

GATE_CLOCK_UNIX_SECONDS = PHASE_7_WORLD_CLOCK_UNIX_SECONDS
NAME_OF_THE_WORLD_OF_THE_AGENTS = "phase7_agents"
NUMBER_OF_AGENTS_IN_THE_WORLD = 100
NAME_OF_THE_LIST_OF_THE_AGENTS = "phase7-agents-list"
POSITION_OF_THE_AGENT_OF_THE_WALLET = 7
POSITION_OF_THE_AGENT_OF_ANOTHER_WALLET = 8
POSITION_OF_THE_AGENT_THAT_BORROWS = 20
VERIFIER_ORIGIN = "https://lender.example"
INSURER_ORIGIN = "https://insurer.example"
REGULATOR_ORIGIN = "https://regulator.example"
ATTRIBUTE_NAMES_OF_THE_INSURANCE_SCHEMA = ["coverage_amount", "valid_until", "license_number"]
ATTRIBUTE_NAMES_OF_THE_LICENCE_SCHEMA = ["licence_class", "licensed_until"]
COVERAGE_AMOUNT_OF_THE_GOOD_CREDENTIAL = "5000000"
VALID_UNTIL_OF_THE_GOOD_CREDENTIAL = "20271231"
VALID_UNTIL_OF_THE_EXPIRED_CREDENTIAL = "20261231"
LICENSE_NUMBER_OF_THE_GOOD_CREDENTIAL = "LIC-7731-ZX-42"
THRESHOLD_OF_THE_REQUIREMENT = 1000000


def make_the_agents_world_and_its_trusted_roots() -> Tuple[Any, Any]:
  world = load_or_build_test_world(NAME_OF_THE_WORLD_OF_THE_AGENTS, NUMBER_OF_AGENTS_IN_THE_WORLD, NAME_OF_THE_LIST_OF_THE_AGENTS, 1, GATE_CLOCK_UNIX_SECONDS - 3600)
  return world, trust_signed_list_roots([world.signed_root_record], [world.publisher_public_key_hexadecimal])


def make_the_arguments_of_an_agent(world: Any, position: int, now_unix_seconds: Optional[int] = None) -> Dict[str, Any]:
  """The arguments that every create function of R1/R2 takes for the agent at a position of the world's list (TEST DATA: the secret is derived from a public seed)."""
  return dict(secret_scalar=world.secrets_by_position[position], published_list_text=world.published_list_text, signed_root_record=world.signed_root_record,
              trusted_publisher_public_keys_hexadecimal=[world.publisher_public_key_hexadecimal], now_unix_seconds=GATE_CLOCK_UNIX_SECONDS if now_unix_seconds is None else now_unix_seconds)


def issue_a_credential_directly_to_a_wallet(library: Any, issuer: Any, link_secret_text: str, attribute_raw_values: Dict[str, str], entropy_text: str) -> str:
  """The issuance of the linked library, without any AIRS presentation (the gate of R9 needs credentials; R10's gate tests the issuance that IS bound to a presentation)."""
  record = issuer.current_public_record()
  offer_text = issuer.make_a_credential_offer()
  request_text, metadata_text = library.create_a_credential_request(credential_definition_text=record.credential_definition_text, link_secret_text=link_secret_text, link_secret_name_text="default",
                                                                    credential_offer_text=offer_text, entropy_text=entropy_text)
  credential_text = issuer.issue_a_credential(credential_offer_text=offer_text, credential_request_text=request_text, attribute_raw_values=attribute_raw_values)
  return library.process_an_issued_credential(credential_text=credential_text, credential_request_metadata_text=metadata_text, link_secret_text=link_secret_text,
                                              credential_definition_text=record.credential_definition_text, revocation_registry_definition_text=record.revocation_registry_definition_text)


class AnonCredsWorldOfTheGateOfR9(NamedTuple):
  """Everything that the gate of R9 needs. The credentials are TEST DATA. `tails_directory` must stay referenced for as long as the world is used (its files are the tails files)."""
  agents_world: Any
  trusted_roots: Any
  library: Any
  tails_directory: Any
  insurer: Any
  foreign_insurer: Any
  link_secret_of_the_wallet: str
  good_credential: str
  expired_credential: str
  credential_to_be_revoked: str
  foreign_credential: str
  record_of_the_insurer_before_the_revocation: Any
  record_of_the_foreign_insurer: Any
  requirement: Any


def build_the_anoncreds_world_of_the_gate_of_r9() -> AnonCredsWorldOfTheGateOfR9:
  agents_world, trusted_roots = make_the_agents_world_and_its_trusted_roots()
  library = CREDENTIAL_LIBRARY_MODULE.AnonCredsVersion_0_2_3_CredentialLibrary()
  tails_directory = CREDENTIAL_LIBRARY_MODULE.make_a_temporary_tails_directory_for_tests_and_demonstrations()
  insurer = CREDENTIAL_LIBRARY_MODULE.AnonCredsIssuerForTestsAndDemonstrations(
    issuer_identifier="did:example:insurer", schema_name="insurance", attribute_names=ATTRIBUTE_NAMES_OF_THE_INSURANCE_SCHEMA, supports_revocation=True, maximum_number_of_credentials=10,
    tails_directory_path=tails_directory.name, status_list_timestamp=GATE_CLOCK_UNIX_SECONDS - 600)
  foreign_insurer = CREDENTIAL_LIBRARY_MODULE.AnonCredsIssuerForTestsAndDemonstrations(
    issuer_identifier="did:example:unknown", schema_name="insurance", attribute_names=ATTRIBUTE_NAMES_OF_THE_INSURANCE_SCHEMA, supports_revocation=True, maximum_number_of_credentials=10,
    tails_directory_path=tails_directory.name, status_list_timestamp=GATE_CLOCK_UNIX_SECONDS - 600)
  link_secret_text = library.create_a_link_secret()
  good = issue_a_credential_directly_to_a_wallet(library, insurer, link_secret_text, {"coverage_amount": COVERAGE_AMOUNT_OF_THE_GOOD_CREDENTIAL, "valid_until": VALID_UNTIL_OF_THE_GOOD_CREDENTIAL,
                                                                                     "license_number": LICENSE_NUMBER_OF_THE_GOOD_CREDENTIAL}, "entropy-good")
  expired = issue_a_credential_directly_to_a_wallet(library, insurer, link_secret_text, {"coverage_amount": COVERAGE_AMOUNT_OF_THE_GOOD_CREDENTIAL, "valid_until": VALID_UNTIL_OF_THE_EXPIRED_CREDENTIAL,
                                                                                        "license_number": "LIC-7731-ZX-43"}, "entropy-expired")
  to_be_revoked = issue_a_credential_directly_to_a_wallet(library, insurer, link_secret_text, {"coverage_amount": COVERAGE_AMOUNT_OF_THE_GOOD_CREDENTIAL, "valid_until": VALID_UNTIL_OF_THE_GOOD_CREDENTIAL,
                                                                                              "license_number": "LIC-7731-ZX-44"}, "entropy-revoked")
  foreign = issue_a_credential_directly_to_a_wallet(library, foreign_insurer, link_secret_text, {"coverage_amount": COVERAGE_AMOUNT_OF_THE_GOOD_CREDENTIAL, "valid_until": VALID_UNTIL_OF_THE_GOOD_CREDENTIAL,
                                                                                                "license_number": "LIC-9999-QQ-01"}, "entropy-foreign")
  insurer_record = insurer.current_public_record()
  requirement = HIDDEN_QUALIFICATION_RECIPE.QualificationRequirement(
    slots=(HIDDEN_QUALIFICATION_RECIPE.CredentialSlotRequirement("insurance", (insurer_record.credential_definition_identifier,), (("coverage_amount", THRESHOLD_OF_THE_REQUIREMENT),), "valid_until", True),),
    maximum_age_of_a_status_list_in_seconds=86400)
  return AnonCredsWorldOfTheGateOfR9(agents_world, trusted_roots, library, tails_directory, insurer, foreign_insurer, link_secret_text, good, expired, to_be_revoked, foreign, insurer_record,
                                     foreign_insurer.current_public_record(), requirement)


class CheatingAttempt(NamedTuple):
  """presentation: what the cheating wallet sends (None when the linked library itself refused to build the credential presentation: `library_refusal_reason`). own_request_text: the request that the
  verifier made. raw_library_verdict_text: what the LINKED LIBRARY alone says about the credential presentation against the verifier's own request ("True", "False" or "ERROR <reason>")."""
  presentation: Optional[Dict[str, Any]]
  own_request_text: str
  credential_presentation_text: Optional[str]
  raw_library_verdict_text: Optional[str]
  library_refusal_reason: Optional[str]
  fresh_challenge_wire_text: str


def make_a_cheating_presentation(*, world: Any, verifier: Any, credential_text: str, link_secret_text: str, form: str = "scoped-nickname", position: int = POSITION_OF_THE_AGENT_OF_THE_WALLET,
                                 edit_the_request_before_proving: Optional[Callable[[Dict[str, Any]], None]] = None, claim_the_verifiers_request_text: bool = True,
                                 records_for_proving: Optional[Sequence[Any]] = None, nickname_to_claim_and_put_in_the_nonce: Optional[str] = None,
                                 agent_challenge_covers_this_credential_presentation_text_instead: Optional[str] = None, fresh_challenge_wire_text: Optional[str] = None,
                                 status_list_timestamp_for_proving: Optional[int] = None) -> CheatingAttempt:
  """A wallet that builds its own request (a copy of the verifier's, optionally edited), proves it with the linked library WITHOUT the checks of the honest wallet, and ties the result to the agent with
  a real R1 or R2 presentation. `claim_the_verifiers_request_text`: write the verifier's own request text into the presentation (the proof was made for the edited one); otherwise the edited one is
  claimed. `nickname_to_claim_and_put_in_the_nonce`: the nickname that the presentation CLAIMS and that the request's nonce is made with (the agent's real proof is for its own nickname)."""
  library = world.library
  r9 = HIDDEN_QUALIFICATION_RECIPE
  fresh = verifier.issue_a_fresh_challenge_for_one_request() if fresh_challenge_wire_text is None else fresh_challenge_wire_text
  verifier_records = verifier.get_the_issuer_public_records()
  proving_records = verifier_records if records_for_proving is None else records_for_proving
  today_number = r9.compute_the_number_of_a_day_from_unix_seconds(GATE_CLOCK_UNIX_SECONDS)
  agent_arguments = make_the_arguments_of_an_agent(world.agents_world, position)
  own_nickname = r9.compute_the_nickname_of_an_agent_at_a_verifier(secret_scalar=agent_arguments["secret_scalar"], verifier_origin=verifier.verifier_origin, nickname_period=verifier.nickname_period) \
    if form == "scoped-nickname" else None
  nickname_in_the_nonce = own_nickname if nickname_to_claim_and_put_in_the_nonce is None else nickname_to_claim_and_put_in_the_nonce
  own_request_text = r9.make_the_presentation_request_text_with_its_nonce(
    requirement=verifier.requirement, issuer_public_records=verifier_records, today_number=today_number, fresh_challenge_wire_text=fresh,
    claimed_nickname_wire_text=nickname_in_the_nonce if form == "scoped-nickname" else None, library=library)
  request_dict = json.loads(own_request_text)
  if proving_records is not verifier_records and records_for_proving is not None:
    # the cheating wallet asks for the status lists that it holds (their timestamps are in the request that it answers)
    request_with_the_proving_records = r9.make_the_presentation_request_body_of_the_relying_party(requirement=verifier.requirement, issuer_public_records=proving_records,
                                                                                                    today_number=today_number, library=library)
    request_dict = dict(request_with_the_proving_records)
    request_dict["nonce"] = json.loads(own_request_text)["nonce"]
  if edit_the_request_before_proving is not None:
    edit_the_request_before_proving(request_dict)
  request_text_for_proving = json.dumps(request_dict, sort_keys=True, separators=(",", ":"))
  facts = library.read_the_facts_of_a_credential(credential_text)
  record_by_identifier = {record.credential_definition_identifier: record for record in proving_records}
  record = record_by_identifier[facts.credential_definition_identifier]
  revocation_inputs = None
  status_list_timestamp = None
  if facts.revocation_registry_identifier is not None:
    status_list_timestamp = library.read_the_timestamp_of_a_status_list(record.revocation_status_list_text) if status_list_timestamp_for_proving is None else status_list_timestamp_for_proving
    revocation_inputs = (record.revocation_registry_definition_text, record.revocation_status_list_text, library.read_the_tails_file_path_of_a_registry_definition(record.revocation_registry_definition_text))
  schemas = {item.schema_identifier: item.schema_text for item in proving_records}
  credential_definitions = {item.credential_definition_identifier: item.credential_definition_text for item in proving_records}
  referents = tuple(request_dict["requested_predicates"].keys())
  try:
    credential_presentation_text = library.create_a_credential_presentation(
      presentation_request_text=request_text_for_proving, credentials_to_present=[CREDENTIAL_LIBRARY_MODULE.CredentialToPresent(credential_text, referents, status_list_timestamp, revocation_inputs)],
      link_secret_text=link_secret_text, schemas_by_identifier_text=schemas, credential_definitions_by_identifier_text=credential_definitions)
  except CREDENTIAL_LIBRARY_MODULE.CredentialLibraryRefused as problem:
    return CheatingAttempt(None, own_request_text, None, None, problem.reason_code, fresh)
  verifier_schemas = {item.schema_identifier: item.schema_text for item in verifier_records}
  verifier_credential_definitions = {item.credential_definition_identifier: item.credential_definition_text for item in verifier_records}
  try:
    raw_library_verdict_text = str(library.verify_a_credential_presentation(
      presentation_text=credential_presentation_text, presentation_request_text=own_request_text, schemas_by_identifier_text=verifier_schemas,
      credential_definitions_by_identifier_text=verifier_credential_definitions,
      revocation_registry_definitions_by_identifier_text={item.revocation_registry_definition_identifier: item.revocation_registry_definition_text for item in verifier_records
                                                          if item.revocation_registry_definition_identifier is not None},
      revocation_status_list_texts=[item.revocation_status_list_text for item in verifier_records if item.revocation_status_list_text is not None]))
  except CREDENTIAL_LIBRARY_MODULE.CredentialLibraryRefused as problem:
    raw_library_verdict_text = f"ERROR {problem.reason_code}"
  covered_text = credential_presentation_text if agent_challenge_covers_this_credential_presentation_text_instead is None else agent_challenge_covers_this_credential_presentation_text_instead
  presentation = r9.assemble_a_hidden_qualification_presentation(
    form_of_the_agent_presentation=form, claimed_nickname_wire_text=nickname_in_the_nonce if form == "scoped-nickname" else None,
    request_answered_text=own_request_text if claim_the_verifiers_request_text else request_text_for_proving, credential_presentation_text=credential_presentation_text,
    fresh_challenge_wire_text=fresh, verifier_origin=verifier.verifier_origin, nickname_period=verifier.nickname_period, **agent_arguments) \
    if agent_challenge_covers_this_credential_presentation_text_instead is None else _assemble_with_a_challenge_that_covers_another_text(
      form=form, claimed_nickname=nickname_in_the_nonce if form == "scoped-nickname" else None, request_text=own_request_text, credential_presentation_text=credential_presentation_text,
      covered_text=covered_text, fresh=fresh, verifier=verifier, agent_arguments=agent_arguments)
  return CheatingAttempt(presentation, own_request_text, credential_presentation_text, raw_library_verdict_text, None, fresh)


def _assemble_with_a_challenge_that_covers_another_text(*, form: str, claimed_nickname: Optional[str], request_text: str, credential_presentation_text: str, covered_text: str, fresh: str, verifier: Any,
                                                        agent_arguments: Dict[str, Any]) -> Dict[str, Any]:
  """An agent presentation made for the challenge that covers (the request, ANOTHER credential presentation text), put next to this credential presentation: the tie that the challenge makes must
  break (`challenge_mismatch`)."""
  made_for_another_text = HIDDEN_QUALIFICATION_RECIPE.assemble_a_hidden_qualification_presentation(
    form_of_the_agent_presentation=form, claimed_nickname_wire_text=claimed_nickname, request_answered_text=request_text, credential_presentation_text=covered_text, fresh_challenge_wire_text=fresh,
    verifier_origin=verifier.verifier_origin, nickname_period=verifier.nickname_period, **agent_arguments)
  return {"composition": made_for_another_text["composition"], "form_of_the_agent_presentation": form, "claimed_nickname_wire_text": claimed_nickname, "request_answered_text": request_text,
          "credential_presentation_text": credential_presentation_text, "agent_presentation": made_for_another_text["agent_presentation"]}
